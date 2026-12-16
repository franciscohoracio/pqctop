package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"pqc-monitor/internal/model"
	"pqc-monitor/internal/probe"
	"pqc-monitor/internal/store"
)

func TestCBOMGoAppDoesNotDeclareGoVersion(t *testing.T) {
	snap := model.Snapshot{
		GeneratedAt: time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC),
		Apps: []model.AppSummary{{
			AppName: "rclone", Executable: "/usr/bin/rclone",
			Client: model.ClientCapability{Support: model.ClientSoporta, Runtime: "Go", RuntimeVersion: "1.25", RuntimeMinVersion: "1.24"},
		}},
		Connections: []model.Connection{{
			PID: 1, AppName: "rclone", Executable: "/usr/bin/rclone", RemoteIP: "203.0.113.1", RemotePort: 22,
			Client: model.ClientCapability{Support: model.ClientSoporta, Runtime: "Go", RuntimeVersion: "1.25", RuntimeMinVersion: "1.24"},
			Probe:  &model.ProbeResult{Protocol: "ssh", ServerState: model.ServerStatePQC, SSHKEXAlgorithms: []string{"mlkem768x25519-sha256"}},
		}},
	}
	raw, err := ExportCBOMWithOptions(snap, CBOMOptions{ToolVersion: "test", SerialNumber: "urn:uuid:test", Timestamp: time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)})
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Components []struct {
			Type    string `json:"type"`
			Name    string `json:"name"`
			Version string `json:"version"`
		} `json:"components"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	found := false
	for _, c := range doc.Components {
		if c.Type == "application" && c.Name == "rclone" {
			found = true
			if c.Version != "" {
				t.Errorf("Go app component version = %q, must not contain Go runtime version", c.Version)
			}
		}
	}
	if !found {
		t.Fatalf("rclone application component not found")
	}
}

func TestMarkdownEscapesMaliciousHostInAction(t *testing.T) {
	host := "[click](http://evil.example)"
	st := store.New()
	defer st.Close()
	st.UpsertConnections([]model.Connection{{
		PID: 1, AppName: "evil", Executable: "/bin/evil", RemoteIP: "203.0.113.5", RemotePort: 80,
		Hostname: host, Active: true,
		Probe: &model.ProbeResult{Protocol: "plaintext", ServerState: model.ServerStateTextoClaro, Reason: "puerto en texto claro"},
	}})
	snap := st.Snapshot()
	if !strings.Contains(snap.Apps[0].Action, host) {
		t.Fatalf("test precondition: action %q should contain the raw host", snap.Apps[0].Action)
	}
	md := string(ExportMarkdown(snap))
	if strings.Contains(md, "[click](http://evil.example)") {
		t.Errorf("Markdown contains unescaped link from action:\n%s", md)
	}
	if !strings.Contains(md, `\[click\]\(http://evil.example\)`) {
		t.Errorf("Markdown does not contain escaped host:\n%s", md)
	}
}

func startProbeApplyServer(t *testing.T, cfg Config) (baseURL, token string, closeFn func()) {
	t.Helper()
	tok := "fedcba9876543210fedcba9876543210"
	var handler http.Handler
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		handler.ServeHTTP(w, r)
	}))
	_, portStr, _ := strings.Cut(srv.Listener.Addr().String(), ":")
	port, _ := strconv.Atoi(portStr)
	cfg.Port = port
	cfg.Token = tok
	handler = NewHandler(cfg)
	return srv.URL, tok, srv.Close
}

func TestAPIProbeApplyTo(t *testing.T) {
	st := store.New(store.WithDebounce(10 * time.Millisecond))
	defer st.Close()
	var schedulerCalls int
	sched := probe.NewScheduler(probe.SchedulerConfig{
		TLSProbe: func(_ context.Context, host string, port uint16, sni string) model.ProbeResult {
			schedulerCalls++
			return model.ProbeResult{Host: host, Port: port, Protocol: "tls", SNI: sni, ServerState: model.ServerStatePQC}
		},
	})
	var hookCalls int
	var gotIP, gotHost, gotTransport string
	var gotPort uint16
	cfg := Config{
		Store:     st,
		Scheduler: sched,
		ProbeDestination: func(_ context.Context, ip string, port uint16, transport, hostname string) (model.ProbeResult, bool, string, error) {
			hookCalls++
			gotIP, gotPort, gotTransport, gotHost = ip, port, transport, hostname
			if ip == "203.0.113.99" {
				return model.ProbeResult{}, false, "", errString("el destino 203.0.113.99:443 no está en la sesión")
			}
			return model.ProbeResult{Host: ip, Port: port, Protocol: "tls", SNI: hostname, ServerState: model.ServerStatePQC},
				true, "resultado aplicado a 203.0.113.10:443", nil
		},
	}
	baseURL, tok, closeFn := startProbeApplyServer(t, cfg)
	defer closeFn()

	doProbe := func(body string, withCookie bool) *http.Response {
		t.Helper()
		req, _ := http.NewRequest(http.MethodPost, baseURL+"/api/probe", strings.NewReader(body))
		req.Header.Set("Origin", baseURL)
		req.Header.Set("Content-Type", "application/json")
		if withCookie {
			req.AddCookie(&http.Cookie{Name: CookieName, Value: tok})
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("POST /api/probe failed: %v", err)
		}
		return resp
	}

	// Without apply_to: response unchanged (no applied/apply_reason) and hook not called.
	resp := doProbe(`{"target":"api.example.com"}`, true)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d", resp.StatusCode)
	}
	var raw map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&raw); err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if hookCalls != 0 || schedulerCalls != 1 {
		t.Errorf("hook=%d scheduler=%d, want 0/1", hookCalls, schedulerCalls)
	}
	if _, ok := raw["applied"]; ok {
		t.Errorf("response without apply_to contains applied: %v", raw)
	}
	if _, ok := raw["apply_reason"]; ok {
		t.Errorf("response without apply_to contains apply_reason: %v", raw)
	}

	// With apply_to: hook called and response adds applied + apply_reason.
	resp = doProbe(`{"target":"api.example.com","apply_to":{"ip":"203.0.113.10","port":443,"transport":"tcp"}}`, true)
	var applied struct {
		Applied     *bool  `json:"applied"`
		ApplyReason string `json:"apply_reason"`
		ServerState string `json:"server_state"`
		SNI         string `json:"sni"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&applied); err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("apply status = %d", resp.StatusCode)
	}
	if gotIP != "203.0.113.10" || gotPort != 443 || gotTransport != "tcp" || gotHost != "api.example.com" {
		t.Errorf("hook args = %s:%d %s %s", gotIP, gotPort, gotTransport, gotHost)
	}
	if applied.Applied == nil || !*applied.Applied || applied.ApplyReason == "" || applied.ServerState != "pqc" || applied.SNI != "api.example.com" {
		t.Errorf("apply response = %+v", applied)
	}

	// Foreign destination error -> 400 and no probe.
	beforeScheduler := schedulerCalls
	resp = doProbe(`{"target":"api.example.com","apply_to":{"ip":"203.0.113.99","port":443,"transport":"tcp"}}`, true)
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Errorf("foreign destination status = %d, want 400", resp.StatusCode)
	}
	if schedulerCalls != beforeScheduler {
		t.Errorf("foreign destination triggered scheduler")
	}

	// Without token -> 401 and hook/handler not executed.
	beforeHook := hookCalls
	resp = doProbe(`{"target":"api.example.com","apply_to":{"ip":"203.0.113.10","port":443}}`, false)
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("no-token status = %d, want 401", resp.StatusCode)
	}
	if hookCalls != beforeHook {
		t.Errorf("unauthorized request executed hook")
	}
}

type errString string

func (e errString) Error() string { return string(e) }
