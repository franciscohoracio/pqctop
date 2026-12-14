package server

import (
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"pqc-monitor/internal/model"
	"pqc-monitor/internal/store"
)

func seedDeterministicStore() *store.Store {
	fixedNow := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
	certExp := time.Date(2027, 6, 1, 0, 0, 0, 0, time.UTC)

	st := store.New(store.WithClock(func() time.Time { return fixedNow }))
	st.UpsertConnections([]model.Connection{
		{
			PID:            1001,
			AppName:        "Google Chrome",
			Executable:     "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
			RemoteIP:       "1.1.1.1",
			RemotePort:     443,
			Hostname:       "cloudflare.com",
			NameSource:     model.NameSourceCertificado,
			NameConfidence: model.NameConfidenceAproximada,
			Active:         true,
			FirstSeen:      fixedNow,
			LastSeen:       fixedNow,
			Probe: &model.ProbeResult{
				Host:           "cloudflare.com",
				Port:           443,
				Protocol:       "tls",
				SNI:            "cloudflare.com",
				ServerState:    model.ServerStatePQC,
				TLSVersion:     model.TLSVersion13,
				TLSVersionName: "TLS 1.3",
				CipherSuite:    "TLS_AES_128_GCM_SHA256",
				CurveID:        model.CurveX25519MLKEM768,
				CurveName:      "X25519MLKEM768",
				Certificate: &model.CertInfo{
					KeyAlgorithm:       "ECDSA",
					KeySize:            256,
					SignatureAlgorithm: "ECDSA-SHA256",
					Issuer:             "WE1",
					Subject:            "cloudflare.com",
					DNSNames:           []string{"cloudflare.com"},
					NotAfter:           certExp,
					Valid:              true,
				},
				ProbedAt: fixedNow,
			},
			Client: model.ClientCapability{
				Protocol:   "tls",
				Support:    model.ClientSoporta,
				Confidence: model.ClientConfidenceAlta,
				Source:     "https://chromestatus.com/feature/5257822742249472",
				SourceURL:  "https://chromestatus.com/feature/5257822742249472",
				AppName:    "Google Chrome",
				Version:    "131.0.6778.85",
				MinVersion: "131",
				Algorithm:  "X25519MLKEM768",
			},
		},
		{
			PID:        2002,
			AppName:    "LegacyApp",
			Executable: "/usr/local/bin/legacy-app",
			RemoteIP:   "198.51.100.10",
			RemotePort: 80,
			Hostname:   "insecure.example",
			Active:     true,
			FirstSeen:  fixedNow,
			LastSeen:   fixedNow,
			Probe: &model.ProbeResult{
				Host:        "insecure.example",
				Port:        80,
				Protocol:    "plaintext",
				ServerState: model.ServerStateTextoClaro,
				Reason:      "puerto en texto claro",
				ProbedAt:    fixedNow,
			},
			Client: model.ClientCapability{
				Protocol: "tls",
				Support:  model.ClientDesconocido,
				Source:   "sin datos",
			},
		},
		{
			// Hostile names from the network must be neutralized in CSV and Markdown.
			PID:        3003,
			AppName:    "@evil",
			Executable: "/opt/evil/bin/evil",
			RemoteIP:   "203.0.113.9",
			RemotePort: 443,
			Hostname:   `=HYPERLINK("evil.example","x")`,
			Active:     true,
			FirstSeen:  fixedNow,
			LastSeen:   fixedNow,
			Client: model.ClientCapability{
				Protocol: "tls",
				Support:  model.ClientDesconocido,
				Source:   "sin datos",
			},
		},
	})
	return st
}

func TestExportGoldenFormats(t *testing.T) {
	st := seedDeterministicStore()
	defer st.Close()

	baseURL, _, tok, closeFn := startTestServer(t, st, nil)
	defer closeFn()

	formats := []struct {
		query      string
		goldenFile string
		wantCT     string
	}{
		{"json", "export.json.golden", "application/json"},
		{"csv", "export.csv.golden", "text/csv"},
		{"md", "export.md.golden", "text/markdown"},
	}

	for _, tc := range formats {
		t.Run("format="+tc.query, func(t *testing.T) {
			req, _ := http.NewRequest(http.MethodGet, baseURL+"/api/export?format="+tc.query, nil)
			req.AddCookie(&http.Cookie{Name: CookieName, Value: tok})
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Fatalf("GET /api/export?format=%s failed: %v", tc.query, err)
			}
			defer resp.Body.Close()

			if resp.StatusCode != http.StatusOK {
				t.Fatalf("status = %d, want 200", resp.StatusCode)
			}
			got, err := io.ReadAll(resp.Body)
			if err != nil {
				t.Fatalf("reading body: %v", err)
			}

			goldenPath := filepath.Join("testdata", tc.goldenFile)
			if os.Getenv("UPDATE_GOLDEN") == "1" {
				if err := os.MkdirAll("testdata", 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(goldenPath, got, 0o644); err != nil {
					t.Fatal(err)
				}
			}

			want, err := os.ReadFile(goldenPath)
			if err != nil {
				t.Fatalf("reading golden file %s: %v", goldenPath, err)
			}
			gotNorm := strings.ReplaceAll(string(got), "\r\n", "\n")
			wantNorm := strings.ReplaceAll(string(want), "\r\n", "\n")
			if gotNorm != wantNorm {
				t.Errorf("export %s mismatch:\n--- GOT ---\n%s\n--- WANT ---\n%s", tc.query, gotNorm, wantNorm)
			}
		})
	}

	// Invalid format -> 400.
	reqBad, _ := http.NewRequest(http.MethodGet, baseURL+"/api/export?format=xml", nil)
	reqBad.AddCookie(&http.Cookie{Name: CookieName, Value: tok})
	respBad, err := http.DefaultClient.Do(reqBad)
	if err != nil {
		t.Fatal(err)
	}
	defer respBad.Body.Close()
	if respBad.StatusCode != http.StatusBadRequest {
		t.Errorf("invalid format status = %d, want 400", respBad.StatusCode)
	}
}

func TestExportEdgeCasesCSVAndMarkdown(t *testing.T) {
	now := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)

	// Empty snapshot in Markdown prints empty state message.
	emptyMD := string(ExportMarkdown(model.Snapshot{GeneratedAt: now}))
	if !strings.Contains(emptyMD, "Sin aplicaciones registradas") {
		t.Errorf("expected empty-apps notice in Markdown, got:\n%s", emptyMD)
	}
	// Limitations name both high-confidence capture sources and the reserved-domain rule.
	for _, want := range []string{"`sni-observado`", "`dns-observado`", "`.invalid`", "respuestas DNS sin cifrar"} {
		if !strings.Contains(emptyMD, want) {
			t.Errorf("Markdown limitations missing %q", want)
		}
	}

	// CSV with TLS CipherSuite fallback + invalid cert + SSH connection; Markdown with medium confidence & blank version/support.
	snap := model.Snapshot{
		GeneratedAt: now,
		Apps: []model.AppSummary{
			{
				AppName:          "GoTool|v1\nline2",
				DestinationCount: 1,
				WorstVerdict:     model.VerdictProtegida,
				Client: model.ClientCapability{
					Support:    "",
					Confidence: model.ClientConfidenceMedia,
				},
				Action: "Revisar | acción",
			},
		},
		Connections: []model.Connection{
			{
				PID:        10,
				AppName:    "old-tls",
				RemoteIP:   "198.51.100.5",
				RemotePort: 443,
				Probe: &model.ProbeResult{
					Protocol:    "tls",
					CipherSuite: "TLS_RSA_WITH_AES_128_GCM_SHA256",
					ServerState: model.ServerStateLegacy,
					Certificate: &model.CertInfo{
						KeyAlgorithm: "RSA",
						KeySize:      2048,
						Valid:        false,
					},
				},
				Client:  model.ClientCapability{Support: model.ClientDesconocido},
				Verdict: model.VerdictLegacy,
			},
			{
				PID:        20,
				AppName:    "ssh",
				RemoteIP:   "198.51.100.6",
				RemotePort: 22,
				Hostname:   "git.example.test",
				Probe: &model.ProbeResult{
					Protocol:         "ssh",
					ServerState:      model.ServerStatePQC,
					SSHBanner:        "SSH-2.0-OpenSSH_9.9",
					SSHKEXAlgorithms: []string{"mlkem768x25519-sha256"},
				},
				Client:  model.ClientCapability{Support: model.ClientSoporta, AppName: "OpenSSH", Version: "9.9p1"},
				Verdict: model.VerdictProtegida,
			},
		},
	}

	csvBytes, err := ExportCSV(snap)
	if err != nil {
		t.Fatalf("ExportCSV failed: %v", err)
	}
	csvStr := string(csvBytes)
	for _, want := range []string{
		"TLS_RSA_WITH_AES_128_GCM_SHA256",
		"RSA 2048 (no válido)",
		"mlkem768x25519-sha256",
		"SSH-2.0-OpenSSH_9.9",
		"OpenSSH",
		"soporta (9.9p1)",
	} {
		if !strings.Contains(csvStr, want) {
			t.Errorf("ExportCSV missing %q in:\n%s", want, csvStr)
		}
	}

	mdStr := string(ExportMarkdown(snap))
	for _, want := range []string{`GoTool\|v1 line2`, "—", `desconocido \(≈\)`, `Revisar \| acción`} {
		if !strings.Contains(mdStr, want) {
			t.Errorf("ExportMarkdown missing %q in:\n%s", want, mdStr)
		}
	}
}
