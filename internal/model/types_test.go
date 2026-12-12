package model

import (
	"encoding/json"
	"reflect"
	"testing"
	"time"
)

func TestModelJSONRoundTrip(t *testing.T) {
	now := time.Date(2026, 12, 12, 10, 30, 0, 0, time.UTC)
	expiry := time.Date(2027, 6, 1, 0, 0, 0, 0, time.UTC)

	original := Snapshot{
		GeneratedAt: now,
		Summary: Summary{
			AppsSeen:                 2,
			TotalConnections:         2,
			ProtectedConnections:     1,
			ProtectedPercent:         50,
			AppsToUpdate:             0,
			DestinationsWithoutPQC:   1,
			IndeterminateConnections: 0,
			CoveragePercent:          100,
		},
		Apps: []AppSummary{
			{
				AppName:    "Google Chrome",
				Executable: "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
				Client: ClientCapability{
					Protocol:   "tls",
					Support:    ClientSoporta,
					Confidence: ClientConfidenceAlta,
					Source:     "apps.json",
					SourceURL:  "https://chromestatus.com/feature/5257822742249472",
					AppName:    "Google Chrome",
					Version:    "131.0.6778.85",
					MinVersion: "131",
					Algorithm:  "X25519MLKEM768",
				},
				DestinationCount: 1,
				WorstVerdict:     VerdictProtegida,
				VerdictCounts: map[Verdict]int{
					VerdictProtegida: 1,
				},
				Action: "Protección probable",
			},
		},
		Connections: []Connection{
			{
				PID:            4242,
				AppName:        "Google Chrome",
				Executable:     "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
				RemoteIP:       "1.1.1.1",
				RemotePort:     443,
				Hostname:       "cloudflare.com",
				NameSource:     NameSourceCertificado,
				NameConfidence: NameConfidenceAproximada,
				Active:         true,
				FirstSeen:      now.Add(-5 * time.Minute),
				LastSeen:       now,
				Probe: &ProbeResult{
					Host:           "cloudflare.com",
					Port:           443,
					Protocol:       "tls",
					SNI:            "cloudflare.com",
					ServerState:    ServerStatePQC,
					TLSVersion:     0x0304,
					TLSVersionName: "TLS 1.3",
					CipherSuite:    "TLS_AES_128_GCM_SHA256",
					CurveID:        0x11ec,
					CurveName:      "X25519MLKEM768",
					Certificate: &CertInfo{
						KeyAlgorithm:       "ECDSA",
						KeySize:            256,
						SignatureAlgorithm: "ECDSA-SHA256",
						Issuer:             "WE1",
						Subject:            "cloudflare.com",
						DNSNames:           []string{"cloudflare.com", "*.cloudflare.com"},
						NotAfter:           expiry,
						Valid:              true,
					},
					ProbedAt: now,
				},
				Client: ClientCapability{
					Protocol:   "tls",
					Support:    ClientSoporta,
					Confidence: ClientConfidenceAlta,
					Source:     "apps.json",
					SourceURL:  "https://chromestatus.com/feature/5257822742249472",
					AppName:    "Google Chrome",
					Version:    "131.0.6778.85",
					MinVersion: "131",
					Algorithm:  "X25519MLKEM768",
				},
				Verdict:      VerdictProtegida,
				VerdictLabel: VerdictProtegida.Label(),
				Action:       "Protección probable",
			},
			{
				PID:        5151,
				AppName:    "ssh",
				Executable: "/usr/bin/ssh",
				RemoteIP:   "198.51.100.10",
				RemotePort: 22,
				Active:     false,
				FirstSeen:  now.Add(-10 * time.Minute),
				LastSeen:   now.Add(-2 * time.Minute),
				Probe: &ProbeResult{
					Host:                 "198.51.100.10",
					Port:                 22,
					Protocol:             "ssh",
					ServerState:          ServerStateClasico,
					SSHBanner:            "SSH-2.0-OpenSSH_8.9p1",
					SSHKEXAlgorithms:     []string{"curve25519-sha256", "diffie-hellman-group14-sha256"},
					SSHHostKeyAlgorithms: []string{"ssh-ed25519", "rsa-sha2-512"},
					ProbedAt:             now,
				},
				Client: ClientCapability{
					Protocol:   "ssh",
					Support:    ClientSoporta,
					Confidence: ClientConfidenceAlta,
					Source:     "OpenSSH 10.0",
					Version:    "10.0",
				},
				Verdict:      VerdictSinPQCProveedor,
				VerdictLabel: VerdictSinPQCProveedor.Label(),
				Action:       "Depende del proveedor",
			},
		},
	}

	raw, err := json.Marshal(original)
	if err != nil {
		t.Fatalf("json.Marshal failed: %v", err)
	}

	var decoded Snapshot
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatalf("json.Unmarshal failed: %v", err)
	}

	if !reflect.DeepEqual(original, decoded) {
		t.Fatalf("round-trip mismatch:\noriginal: %+v\ndecoded:  %+v", original, decoded)
	}
}
