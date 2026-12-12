package server

import (
	"bufio"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"pqc-monitor/internal/model"
	"pqc-monitor/internal/probe"
	"pqc-monitor/internal/store"
)

func startTestServer(t *testing.T, st *store.Store, sched *probe.Scheduler) (baseURL string, hostHeader string, token string, closeFn func()) {
	t.Helper()
	tok := "fedcba9876543210fedcba9876543210"

	// Create server first so we know its ephemeral port, then mount security middleware with that exact port.
	var handler http.Handler
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		handler.ServeHTTP(w, r)
	}))

	addr := srv.Listener.Addr().String()
	_, portStr, _ := strings.Cut(addr, ":")
	port, _ := strconv.Atoi(portStr)

	handler = NewHandler(Config{
		Store:     st,
		Scheduler: sched,
		Port:      port,
		Token:     tok,
	})

	return srv.URL, addr, tok, srv.Close
}

func TestAPISnapshotAndProbe(t *testing.T) {
	st := store.New(store.WithDebounce(20 * time.Millisecond))
	defer st.Close()

	st.UpsertConnections([]model.Connection{
		{
			PID:        42,
			AppName:    "Chrome",
			Executable: "/bin/chrome",
			RemoteIP:   "1.1.1.1",
			RemotePort: 443,
			Active:     true,
		},
	})

	sched := probe.NewScheduler(probe.SchedulerConfig{
		TLSProbe: func(ctx context.Context, host string, port uint16, sni string) model.ProbeResult {
			return model.ProbeResult{
				Host:           host,
				Port:           port,
				Protocol:       "tls",
				SNI:            sni,
				ServerState:    model.ServerStatePQC,
				TLSVersion:     model.TLSVersion13,
				TLSVersionName: "TLS 1.3",
				CurveID:        model.CurveX25519MLKEM768,
				CurveName:      "X25519MLKEM768",
			}
		},
	})

	baseURL, _, tok, closeFn := startTestServer(t, st, sched)
	defer closeFn()

	// 1. GET /api/snapshot with valid cookie.
	req, _ := http.NewRequest(http.MethodGet, baseURL+"/api/snapshot", nil)
	req.AddCookie(&http.Cookie{Name: CookieName, Value: tok})
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("GET /api/snapshot failed: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /api/snapshot status = %d, want 200", resp.StatusCode)
	}
	var snap model.Snapshot
	if err := json.NewDecoder(resp.Body).Decode(&snap); err != nil {
		t.Fatalf("decode snapshot failed: %v", err)
	}
	if len(snap.Connections) != 1 || snap.Summary.AppsSeen != 1 {
		t.Fatalf("unexpected snapshot: %+v", snap)
	}

	// 2. POST /api/probe with matching Origin and valid cookie.
	reqProbe, _ := http.NewRequest(http.MethodPost, baseURL+"/api/probe", strings.NewReader(`{"target":"cloudflare.com"}`))
	reqProbe.Header.Set("Origin", baseURL)
	reqProbe.Header.Set("Content-Type", "application/json")
	reqProbe.AddCookie(&http.Cookie{Name: CookieName, Value: tok})
	respProbe, err := http.DefaultClient.Do(reqProbe)
	if err != nil {
		t.Fatalf("POST /api/probe failed: %v", err)
	}
	defer respProbe.Body.Close()
	if respProbe.StatusCode != http.StatusOK {
		t.Fatalf("POST /api/probe status = %d, want 200", respProbe.StatusCode)
	}
	var pr model.ProbeResult
	if err := json.NewDecoder(respProbe.Body).Decode(&pr); err != nil {
		t.Fatalf("decode probe result failed: %v", err)
	}
	if pr.ServerState != model.ServerStatePQC || pr.CurveName != "X25519MLKEM768" {
		t.Errorf("unexpected probe result: %+v", pr)
	}
}

func TestAPIEventsSSEStreamReceivesUpdate(t *testing.T) {
	st := store.New(store.WithDebounce(30 * time.Millisecond))
	defer st.Close()

	baseURL, _, tok, closeFn := startTestServer(t, st, nil)
	defer closeFn()

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, baseURL+"/api/events", nil)
	req.AddCookie(&http.Cookie{Name: CookieName, Value: tok})
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("GET /api/events failed: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("SSE status = %d, want 200", resp.StatusCode)
	}
	if ct := resp.Header.Get("Content-Type"); !strings.Contains(ct, "text/event-stream") {
		t.Fatalf("SSE Content-Type = %q, want text/event-stream", ct)
	}

	scanner := bufio.NewScanner(resp.Body)
	// Wait for initial ": connected" comment so subscription is active.
	if !scanner.Scan() || !strings.HasPrefix(scanner.Text(), ":") {
		t.Fatalf("expected initial SSE comment, got %q (err=%v)", scanner.Text(), scanner.Err())
	}

	// Mutate store -> expect SSE event: snapshot + data: {...}.
	st.UpsertConnections([]model.Connection{
		{
			PID:        99,
			AppName:    "Safari",
			Executable: "/Applications/Safari.app/Contents/MacOS/Safari",
			RemoteIP:   "1.1.1.1",
			RemotePort: 443,
			Active:     true,
		},
	})

	var gotEvent, gotData string
	for scanner.Scan() {
		line := scanner.Text()
		if strings.HasPrefix(line, "event: ") {
			gotEvent = strings.TrimPrefix(line, "event: ")
		}
		if strings.HasPrefix(line, "data: ") {
			gotData = strings.TrimPrefix(line, "data: ")
			break
		}
	}

	if gotEvent != "snapshot" {
		t.Fatalf("SSE event = %q, want snapshot", gotEvent)
	}
	var snap model.Snapshot
	if err := json.Unmarshal([]byte(gotData), &snap); err != nil {
		t.Fatalf("failed to parse SSE snapshot JSON %q: %v", gotData, err)
	}
	if len(snap.Connections) != 1 || snap.Connections[0].AppName != "Safari" {
		t.Errorf("unexpected SSE snapshot payload: %+v", snap)
	}
}

type nonFlusherWriter struct {
	header http.Header
	code   int
	body   strings.Builder
}

func (w *nonFlusherWriter) Header() http.Header         { return w.header }
func (w *nonFlusherWriter) WriteHeader(statusCode int)  { w.code = statusCode }
func (w *nonFlusherWriter) Write(p []byte) (int, error) { return w.body.Write(p) }

func TestAPIRoutesAndErrorBranches(t *testing.T) {
	st := store.New(store.WithDebounce(20 * time.Millisecond))
	defer st.Close()

	sched := probe.NewScheduler(probe.SchedulerConfig{
		TLSProbe: func(_ context.Context, host string, port uint16, sni string) model.ProbeResult {
			return model.ProbeResult{Host: host, Port: port, Protocol: "tls", SNI: sni, ServerState: model.ServerStatePQC}
		},
	})

	// 1. Server with nil scheduler returns 503 on POST /api/probe and serves default HTML on GET /.
	baseNil, _, tokNil, closeNil := startTestServer(t, st, nil)
	defer closeNil()

	reqRoot, _ := http.NewRequest(http.MethodGet, baseNil+"/", nil)
	reqRoot.AddCookie(&http.Cookie{Name: CookieName, Value: tokNil})
	respRoot, err := http.DefaultClient.Do(reqRoot)
	if err != nil {
		t.Fatalf("GET / failed: %v", err)
	}
	respRoot.Body.Close()
	if respRoot.StatusCode != http.StatusOK {
		t.Errorf("GET / status = %d, want 200", respRoot.StatusCode)
	}

	reqNoSched, _ := http.NewRequest(http.MethodPost, baseNil+"/api/probe", strings.NewReader(`{"target":"example.com"}`))
	reqNoSched.Header.Set("Origin", baseNil)
	reqNoSched.AddCookie(&http.Cookie{Name: CookieName, Value: tokNil})
	respNoSched, err := http.DefaultClient.Do(reqNoSched)
	if err != nil {
		t.Fatal(err)
	}
	respNoSched.Body.Close()
	if respNoSched.StatusCode != http.StatusServiceUnavailable {
		t.Errorf("POST /api/probe with nil scheduler status = %d, want 503", respNoSched.StatusCode)
	}

	// 2. Probe request validation errors and host-only payload.
	base, _, tok, closeFn := startTestServer(t, st, sched)
	defer closeFn()

	postProbe := func(body string) *http.Response {
		req, _ := http.NewRequest(http.MethodPost, base+"/api/probe", strings.NewReader(body))
		req.Header.Set("Origin", base)
		req.AddCookie(&http.Cookie{Name: CookieName, Value: tok})
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("POST /api/probe(%s) failed: %v", body, err)
		}
		return resp
	}

	// Invalid JSON -> 400.
	rBadJSON := postProbe(`{invalid`)
	rBadJSON.Body.Close()
	if rBadJSON.StatusCode != http.StatusBadRequest {
		t.Errorf("invalid JSON status = %d, want 400", rBadJSON.StatusCode)
	}

	// Empty payload -> 400.
	rEmpty := postProbe(`{}`)
	rEmpty.Body.Close()
	if rEmpty.StatusCode != http.StatusBadRequest {
		t.Errorf("empty payload status = %d, want 400", rEmpty.StatusCode)
	}

	// Invalid target port -> 400.
	rBadPort := postProbe(`{"target":"example.com:99999"}`)
	rBadPort.Body.Close()
	if rBadPort.StatusCode != http.StatusBadRequest {
		t.Errorf("invalid port status = %d, want 400", rBadPort.StatusCode)
	}

	// Explicit host without port defaults to 443 -> 200.
	rHost := postProbe(`{"host":"cloudflare.com"}`)
	defer rHost.Body.Close()
	if rHost.StatusCode != http.StatusOK {
		t.Fatalf("host-only probe status = %d, want 200", rHost.StatusCode)
	}
	var pr model.ProbeResult
	if err := json.NewDecoder(rHost.Body).Decode(&pr); err != nil {
		t.Fatal(err)
	}
	if pr.Host != "cloudflare.com" || pr.Port != 443 {
		t.Errorf("unexpected host-only ProbeResult: %+v", pr)
	}

	// 3. GET /api/events with non-Flusher ResponseWriter returns 500.
	h := NewHandler(Config{Store: st, Port: 8080, Token: tok})
	reqSSE := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8080/api/events", nil)
	reqSSE.Host = "127.0.0.1:8080"
	reqSSE.Header.Set("X-PQC-Token", tok)
	nf := &nonFlusherWriter{header: make(http.Header)}
	h.ServeHTTP(nf, reqSSE)
	if nf.code != http.StatusInternalServerError {
		t.Errorf("non-flusher SSE status = %d, want 500", nf.code)
	}
}

func TestAPICaptureTokenProtectedAndManualQUICAndCBOMExport(t *testing.T) {
	st := store.New()
	defer st.Close()

	var gotQUICProbe bool
	sched := probe.NewScheduler(probe.SchedulerConfig{
		QUICProbe: func(_ context.Context, host string, port uint16, sni string) model.ProbeResult {
			gotQUICProbe = true
			return model.ProbeResult{
				Host:        host,
				Port:        port,
				Transport:   model.TransportQUIC,
				Protocol:    "tls",
				SNI:         sni,
				TLSVersion:  model.TLSVersion13,
				CurveID:     model.CurveX25519MLKEM768,
				CurveName:   "X25519MLKEM768",
				ServerState: model.ServerStatePQC,
			}
		},
	})

	tok := "0123456789abcdef0123456789abcdef"
	var captureEnabled bool
	h := NewHandler(Config{
		Store:     st,
		Scheduler: sched,
		SetCapture: func(enabled bool) model.CaptureStatus {
			captureEnabled = enabled
			if enabled {
				return model.CaptureStatus{State: model.CaptureStateActiva, Interfaces: []string{"en0"}}
			}
			return model.CaptureStatus{State: model.CaptureStateDesactivada}
		},
		ToolVersion: "0.2.0",
		Port:        8080,
		Token:       tok,
	})

	// 1. POST /api/capture without token -> rejected (401/403).
	reqNoTok := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8080/api/capture", strings.NewReader(`{"enabled":true}`))
	reqNoTok.Host = "127.0.0.1:8080"
	reqNoTok.Header.Set("Origin", "http://127.0.0.1:8080")
	recNoTok := httptest.NewRecorder()
	h.ServeHTTP(recNoTok, reqNoTok)
	if recNoTok.Code != http.StatusUnauthorized && recNoTok.Code != http.StatusForbidden {
		t.Fatalf("POST /api/capture without token status = %d, want 401/403", recNoTok.Code)
	}
	if captureEnabled {
		t.Fatalf("capture must not be enabled without valid token")
	}

	// 2. POST /api/capture with valid token + Origin -> 200 activa.
	reqCap := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8080/api/capture", strings.NewReader(`{"enabled":true}`))
	reqCap.Host = "127.0.0.1:8080"
	reqCap.Header.Set("Origin", "http://127.0.0.1:8080")
	reqCap.Header.Set("X-PQC-Token", tok)
	recCap := httptest.NewRecorder()
	h.ServeHTTP(recCap, reqCap)
	if recCap.Code != http.StatusOK || !captureEnabled {
		t.Fatalf("POST /api/capture authorized status=%d enabled=%v", recCap.Code, captureEnabled)
	}
	var stResp model.CaptureStatus
	if err := json.NewDecoder(recCap.Body).Decode(&stResp); err != nil {
		t.Fatal(err)
	}
	if stResp.State != model.CaptureStateActiva {
		t.Errorf("CaptureStatus = %+v, want activa", stResp)
	}

	// 3. POST /api/probe with quic:true invokes QUICProbe.
	reqQ := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8080/api/probe", strings.NewReader(`{"target":"cloudflare.com","quic":true}`))
	reqQ.Host = "127.0.0.1:8080"
	reqQ.Header.Set("Origin", "http://127.0.0.1:8080")
	reqQ.Header.Set("X-PQC-Token", tok)
	recQ := httptest.NewRecorder()
	h.ServeHTTP(recQ, reqQ)
	if recQ.Code != http.StatusOK || !gotQUICProbe {
		t.Fatalf("POST /api/probe quic status=%d gotQUIC=%v", recQ.Code, gotQUICProbe)
	}
	var pr model.ProbeResult
	if err := json.NewDecoder(recQ.Body).Decode(&pr); err != nil {
		t.Fatal(err)
	}
	if pr.Transport != model.TransportQUIC || pr.CurveName != "X25519MLKEM768" {
		t.Errorf("unexpected QUIC ProbeResult: %+v", pr)
	}

	// 4. GET /api/export?format=cbom returns CycloneDX 1.6 JSON.
	reqCBOM := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8080/api/export?format=cbom", nil)
	reqCBOM.Host = "127.0.0.1:8080"
	reqCBOM.Header.Set("X-PQC-Token", tok)
	recCBOM := httptest.NewRecorder()
	h.ServeHTTP(recCBOM, reqCBOM)
	if recCBOM.Code != http.StatusOK {
		t.Fatalf("GET /api/export?format=cbom status=%d, want 200", recCBOM.Code)
	}
	if !strings.Contains(recCBOM.Header().Get("Content-Disposition"), ".cdx.json") {
		t.Errorf("expected .cdx.json Content-Disposition, got %q", recCBOM.Header().Get("Content-Disposition"))
	}
	if !strings.Contains(recCBOM.Body.String(), `"specVersion": "1.6"`) {
		t.Errorf("CBOM response missing specVersion 1.6")
	}
	if strings.Contains(recCBOM.Body.String(), "pqc-monitor:anonymized") {
		t.Errorf("plain CBOM must not be flagged as anonymized")
	}

	// 5. GET /api/export?format=cbom&anonymize=1 returns the anonymized CBOM.
	reqAnon := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8080/api/export?format=cbom&anonymize=1", nil)
	reqAnon.Host = "127.0.0.1:8080"
	reqAnon.Header.Set("X-PQC-Token", tok)
	recAnon := httptest.NewRecorder()
	h.ServeHTTP(recAnon, reqAnon)
	if recAnon.Code != http.StatusOK {
		t.Fatalf("GET /api/export?format=cbom&anonymize=1 status=%d, want 200", recAnon.Code)
	}
	if cd := recAnon.Header().Get("Content-Disposition"); !strings.Contains(cd, ".cdx.json") {
		t.Errorf("expected .cdx.json Content-Disposition, got %q", cd)
	}
	body := recAnon.Body.String()
	if !strings.Contains(body, `"name": "equipo-anonimo"`) || !strings.Contains(body, `"pqc-monitor:anonymized"`) {
		t.Errorf("anonymized CBOM response not anonymized:\n%s", body)
	}
	if h, err := os.Hostname(); err == nil && len(h) > 3 && strings.Contains(body, h) {
		t.Errorf("anonymized CBOM response leaks host name %q", h)
	}
}

func TestAPICapturePreflightAuthAndResponse(t *testing.T) {
	st := store.New()
	defer st.Close()

	tok := "abcdef0123456789abcdef0123456789"
	called := false
	h := NewHandler(Config{
		Store: st,
		CheckCaptureReadiness: func() model.CapturePreflight {
			called = true
			return model.CapturePreflight{
				OS:      "darwin",
				Ready:   false,
				Summary: "Falta ChmodBPF",
				Checks: []model.PreflightCheck{
					{ID: "bpf_open", Label: "Lectura /dev/bpf*", Status: model.PreflightStatusFail, Detail: "EACCES"},
				},
				Steps: []model.RemediationStep{
					{Title: "Instalar ChmodBPF", Detail: "Usa Homebrew", Command: "brew install --cask wireshark-chmodbpf"},
				},
			}
		},
		Port:  8080,
		Token: tok,
	})

	// 1. Unauthenticated request -> 401 without invoking preflight.
	reqUnauth := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8080/api/capture/preflight", nil)
	reqUnauth.Host = "127.0.0.1:8080"
	recUnauth := httptest.NewRecorder()
	h.ServeHTTP(recUnauth, reqUnauth)
	if recUnauth.Code != http.StatusUnauthorized {
		t.Fatalf("GET /api/capture/preflight unauth status = %d, want 401", recUnauth.Code)
	}
	if called {
		t.Fatalf("CheckCaptureReadiness must not be called for unauthorized request")
	}

	// 2. Authenticated request -> 200 with structured preflight JSON.
	reqAuth := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8080/api/capture/preflight", nil)
	reqAuth.Host = "127.0.0.1:8080"
	reqAuth.Header.Set("X-PQC-Token", tok)
	recAuth := httptest.NewRecorder()
	h.ServeHTTP(recAuth, reqAuth)
	if recAuth.Code != http.StatusOK || !called {
		t.Fatalf("GET /api/capture/preflight auth status=%d called=%v", recAuth.Code, called)
	}
	var got model.CapturePreflight
	if err := json.NewDecoder(recAuth.Body).Decode(&got); err != nil {
		t.Fatalf("decode preflight response: %v", err)
	}
	if got.OS != "darwin" || got.Ready || len(got.Checks) != 1 || len(got.Steps) != 1 {
		t.Errorf("unexpected preflight response: %+v", got)
	}
}

