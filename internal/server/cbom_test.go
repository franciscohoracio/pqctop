package server

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"pqc-monitor/internal/model"
)

func sampleCBOMSnapshot() model.Snapshot {
	now := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
	certExp := time.Date(2027, 6, 1, 0, 0, 0, 0, time.UTC)

	conns := []model.Connection{
		// Chrome TLS TCP (estimated) with certificate
		{
			PID:        1001,
			AppName:    "Google Chrome",
			Executable: "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
			Transport:  model.TransportTCP,
			RemoteIP:   "1.1.1.1",
			RemotePort: 443,
			Hostname:   "cloudflare.com",
			Evidence:   model.EvidenceEstimada,
			Verdict:    model.VerdictProtegida,
			Client: model.ClientCapability{
				Protocol: "tls",
				Support:  model.ClientSoporta,
				AppName:  "Google Chrome",
				Version:  "156.0.0.0",
			},
			Probe: &model.ProbeResult{
				Host:           "cloudflare.com",
				Port:           443,
				Transport:      model.TransportTCP,
				Protocol:       "tls",
				ServerState:    model.ServerStatePQC,
				TLSVersion:     model.TLSVersion13,
				TLSVersionName: "TLS 1.3",
				CurveID:        model.CurveX25519MLKEM768,
				CurveName:      "X25519MLKEM768",
				Certificate: &model.CertInfo{
					KeyAlgorithm:       "ECDSA",
					KeySize:            256,
					SignatureAlgorithm: "ECDSA-SHA256",
					Issuer:             "WE1",
					Subject:            "cloudflare.com",
					NotAfter:           certExp,
					Valid:              true,
					SHA256:             "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
				},
			},
		},
		// Chrome QUIC (observed) to same destination
		{
			PID:        1001,
			AppName:    "Google Chrome",
			Executable: "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
			Transport:  model.TransportQUIC,
			RemoteIP:   "1.1.1.1",
			RemotePort: 443,
			Hostname:   "cloudflare.com",
			Evidence:   model.EvidenceObservada,
			Verdict:    model.VerdictProtegida,
			Client: model.ClientCapability{
				Protocol:   "tls",
				Support:    model.ClientSoporta,
				Confidence: model.ClientConfidenceObservada,
				AppName:    "Google Chrome",
				Version:    "156.0.0.0",
			},
			Observation: &model.Observation{
				Transport:        model.TransportQUIC,
				Protocol:         "tls",
				TLSVersion:       model.TLSVersion13,
				TLSVersionName:   "TLS 1.3",
				ClientOfferedPQC: true,
				SelectedGroupID:  model.CurveX25519MLKEM768,
				SelectedGroup:    "X25519MLKEM768",
				SNI:              "cloudflare.com",
				ObservedAt:       now,
			},
		},
		// Second app using the exact same TLS TCP destination -> shared protocol asset!
		{
			PID:        2002,
			AppName:    "curl",
			Executable: "/usr/bin/curl",
			Transport:  model.TransportTCP,
			RemoteIP:   "1.1.1.1",
			RemotePort: 443,
			Hostname:   "cloudflare.com",
			Evidence:   model.EvidenceEstimada,
			Verdict:    model.VerdictServidorListo,
			Client: model.ClientCapability{
				Protocol: "tls",
				Support:  model.ClientDesconocido,
				AppName:  "curl",
			},
			Probe: &model.ProbeResult{
				Host:           "cloudflare.com",
				Port:           443,
				Transport:      model.TransportTCP,
				Protocol:       "tls",
				ServerState:    model.ServerStatePQC,
				TLSVersion:     model.TLSVersion13,
				TLSVersionName: "TLS 1.3",
				CurveID:        model.CurveX25519MLKEM768,
				CurveName:      "X25519MLKEM768",
				Certificate: &model.CertInfo{
					KeyAlgorithm:       "ECDSA",
					KeySize:            256,
					SignatureAlgorithm: "ECDSA-SHA256",
					Issuer:             "WE1",
					Subject:            "cloudflare.com",
					NotAfter:           certExp,
					Valid:              true,
					SHA256:             "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
				},
			},
		},
		// SSH with sntrup761 (no NIST level -> pqc-monitor:pqc=true) + classical X25519 destination
		{
			PID:        3003,
			AppName:    "ssh",
			Executable: "/usr/bin/ssh",
			Transport:  model.TransportTCP,
			RemoteIP:   "198.51.100.20",
			RemotePort: 22,
			Hostname:   "git.example.com",
			Evidence:   model.EvidenceObservada,
			Verdict:    model.VerdictProtegida,
			Client: model.ClientCapability{
				Protocol: "ssh",
				Support:  model.ClientSoporta,
				AppName:  "OpenSSH",
				Version:  "9.9p1",
			},
			Observation: &model.Observation{
				Transport:        model.TransportTCP,
				Protocol:         "ssh",
				ClientOfferedPQC: true,
				SelectedKEX:      "sntrup761x25519-sha512@openssh.com",
				ObservedAt:       now,
			},
		},
		{
			PID:        2002,
			AppName:    "curl",
			Executable: "/usr/bin/curl",
			Transport:  model.TransportTCP,
			RemoteIP:   "203.0.113.5",
			RemotePort: 443,
			Hostname:   "classic.example.com",
			Evidence:   model.EvidenceEstimada,
			Verdict:    model.VerdictSinPQCProveedor,
			Client: model.ClientCapability{
				Protocol: "tls",
				Support:  model.ClientDesconocido,
				AppName:  "curl",
			},
			Probe: &model.ProbeResult{
				Host:           "classic.example.com",
				Port:           443,
				Transport:      model.TransportTCP,
				Protocol:       "tls",
				ServerState:    model.ServerStateClasico,
				TLSVersion:     model.TLSVersion13,
				TLSVersionName: "TLS 1.3",
				CurveID:        0x001d,
				CurveName:      "X25519",
			},
		},
	}

	apps := model.AggregateApps(conns)
	return model.Snapshot{
		GeneratedAt: now,
		Summary:     model.ComputeSummary(apps, conns),
		Apps:        apps,
		Connections: conns,
	}
}

func TestExportCBOMGoldenAndDeterminism(t *testing.T) {
	snap := sampleCBOMSnapshot()
	fixedTS := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)

	opts := CBOMOptions{
		ToolVersion:  "0.2.0",
		Hostname:     "workstation.local",
		SerialNumber: "urn:uuid:11111111-2222-4333-8444-555555555555",
		Timestamp:    fixedTS,
	}
	got, err := ExportCBOMWithOptions(snap, opts)
	if err != nil {
		t.Fatalf("ExportCBOMWithOptions failed: %v", err)
	}

	goldenPath := filepath.Join("testdata", "export.cdx.json.golden")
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
		t.Fatalf("reading golden %s: %v", goldenPath, err)
	}
	if strings.ReplaceAll(string(got), "\r\n", "\n") != strings.ReplaceAll(string(want), "\r\n", "\n") {
		t.Errorf("CBOM golden mismatch:\n--- GOT ---\n%s\n--- WANT ---\n%s", got, want)
	}

	// Verify no duplicate bom-ref and no PIDs leaked.
	var parsed cdxBOM
	if err := json.Unmarshal(got, &parsed); err != nil {
		t.Fatalf("invalid CBOM JSON: %v", err)
	}
	if parsed.BOMFormat != "CycloneDX" || parsed.SpecVersion != "1.6" {
		t.Errorf("bomFormat/specVersion = (%q, %q), want (CycloneDX, 1.6)", parsed.BOMFormat, parsed.SpecVersion)
	}
	seenRefs := make(map[string]bool)
	for _, c := range parsed.Components {
		if c.BOMRef != "" {
			if seenRefs[c.BOMRef] {
				t.Errorf("duplicate bom-ref %q", c.BOMRef)
			}
			seenRefs[c.BOMRef] = true
		}
		for _, p := range c.Properties {
			if strings.Contains(strings.ToLower(p.Name), "pid") {
				t.Errorf("CBOM MUST NOT include PIDs, found property %q", p.Name)
			}
		}
	}

	// Determinism: two default exports differ ONLY in serialNumber and metadata.timestamp.
	raw1, err := ExportCBOM(snap)
	if err != nil {
		t.Fatal(err)
	}
	raw2, err := ExportCBOM(snap)
	if err != nil {
		t.Fatal(err)
	}
	var b1, b2 cdxBOM
	if err := json.Unmarshal(raw1, &b1); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw2, &b2); err != nil {
		t.Fatal(err)
	}
	if b1.SerialNumber == b2.SerialNumber {
		t.Errorf("expected distinct serialNumber per export, both got %q", b1.SerialNumber)
	}
	b1.SerialNumber, b2.SerialNumber = "same", "same"
	b1.Metadata.Timestamp, b2.Metadata.Timestamp = "same", "same"
	norm1, _ := json.Marshal(b1)
	norm2, _ := json.Marshal(b2)
	if string(norm1) != string(norm2) {
		t.Errorf("CBOM output is not deterministic across exports")
	}

	// Empty session produces valid CycloneDX 1.6 with metadata and 0 components.
	emptyBytes, err := ExportCBOM(model.Snapshot{})
	if err != nil {
		t.Fatalf("ExportCBOM(empty): %v", err)
	}
	var emptyBOM cdxBOM
	if err := json.Unmarshal(emptyBytes, &emptyBOM); err != nil {
		t.Fatal(err)
	}
	if emptyBOM.BOMFormat != "CycloneDX" || emptyBOM.SpecVersion != "1.6" || len(emptyBOM.Components) != 0 {
		t.Errorf("unexpected empty CBOM: %+v", emptyBOM)
	}
}
