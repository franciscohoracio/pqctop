package server

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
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
		// App installed under the user's home directory: anonymization must hide "ana".
		{
			PID:        4004,
			AppName:    "Tool",
			Executable: "/Users/ana/Applications/Tool.app/Contents/MacOS/Tool",
			Transport:  model.TransportTCP,
			RemoteIP:   "203.0.113.7",
			RemotePort: 22,
			Hostname:   "build.example.com",
			Evidence:   model.EvidenceEstimada,
			Verdict:    model.VerdictProtegida,
			Probe: &model.ProbeResult{
				Host:             "build.example.com",
				Port:             22,
				Transport:        model.TransportTCP,
				Protocol:         "ssh",
				ServerState:      model.ServerStatePQC,
				SSHKEXAlgorithms: []string{"mlkem768x25519-sha256"},
				ProbedAt:         now,
			},
		},
	}

	apps := model.AggregateApps(conns)
	return model.Snapshot{
		GeneratedAt: now,
		Provenance:  model.ComputeProvenance(conns, model.CaptureHistory{}, 0, now),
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

func TestExportCBOMProvenanceProperties(t *testing.T) {
	snap := sampleCBOMSnapshot()
	raw, err := ExportCBOMWithOptions(snap, CBOMOptions{Hostname: "workstation.local"})
	if err != nil {
		t.Fatal(err)
	}
	var doc cdxBOM
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	props := map[string]string{}
	for _, p := range doc.Metadata.Properties {
		props[p.Name] = p.Value
	}
	want := map[string]string{
		"pqc-monitor:capture-ever-active":    "false",
		"pqc-monitor:capture-active-seconds": "0",
		"pqc-monitor:connections-observed":   strconv.Itoa(snap.Provenance.Evidence.Observed),
		"pqc-monitor:connections-estimated":  strconv.Itoa(snap.Provenance.Evidence.Estimated),
		"pqc-monitor:destinations-probed":    strconv.Itoa(snap.Provenance.Probes.Probed),
		"pqc-monitor:destinations-pending":   strconv.Itoa(snap.Provenance.Probes.Pending),
	}
	for k, v := range want {
		if props[k] != v {
			t.Errorf("metadata property %s = %q, want %q", k, props[k], v)
		}
	}
	if _, ok := props["pqc-monitor:anonymized"]; ok {
		t.Errorf("non-anonymized CBOM must not carry pqc-monitor:anonymized")
	}
	if !strings.Contains(string(raw), "workstation.local") || !strings.Contains(string(raw), "/Users/ana/Applications/Tool.app") {
		t.Errorf("non-anonymized CBOM must keep host name and full paths")
	}
}

func TestExportCBOMSessionWithoutCaptureCounts(t *testing.T) {
	var conns []model.Connection
	for i := 0; i < 10; i++ {
		conns = append(conns, model.Connection{
			PID: int32(100 + i), AppName: "app", Executable: "/usr/bin/app",
			RemoteIP: fmt.Sprintf("192.0.2.%d", i+1), RemotePort: 443, Evidence: model.EvidenceEstimada,
		})
	}
	now := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
	snap := model.Snapshot{GeneratedAt: now, Connections: conns, Provenance: model.ComputeProvenance(conns, model.CaptureHistory{}, 0, now)}
	raw, err := ExportCBOMWithOptions(snap, CBOMOptions{Hostname: "h"})
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		`"name": "pqc-monitor:capture-ever-active",
        "value": "false"`,
		`"name": "pqc-monitor:connections-observed",
        "value": "0"`,
		`"name": "pqc-monitor:connections-estimated",
        "value": "10"`,
	} {
		if !strings.Contains(string(raw), want) {
			t.Errorf("CBOM missing %s", want)
		}
	}
}

func TestAnonymizePath(t *testing.T) {
	cases := map[string]string{
		"/Users/ana/Applications/Tool.app/Contents/MacOS/Tool":         "~/Applications/Tool.app/Contents/MacOS/Tool",
		"/home/bob/.local/bin/tool":                                    "~/.local/bin/tool",
		`C:\Users\Carla\AppData\Local\tool.exe`:                        `~\AppData\Local\tool.exe`,
		"/Applications/Google Chrome.app/Contents/MacOS/Google Chrome": "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
		"/usr/bin/curl":                  "/usr/bin/curl",
		`C:\Program Files\Tool\tool.exe`: `C:\Program Files\Tool\tool.exe`,
	}
	for in, want := range cases {
		if got := anonymizePath(in); got != want {
			t.Errorf("anonymizePath(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestExportCBOMAnonymizedGolden(t *testing.T) {
	snap := sampleCBOMSnapshot()
	plain, err := ExportCBOMWithOptions(snap, CBOMOptions{
		ToolVersion: "0.2.0", Hostname: "portatil-ana",
		SerialNumber: "urn:uuid:11111111-2222-4333-8444-555555555555",
		Timestamp:    time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC),
	})
	if err != nil {
		t.Fatal(err)
	}
	got, err := ExportCBOMWithOptions(snap, CBOMOptions{
		ToolVersion: "0.2.0", Hostname: "portatil-ana", Anonymize: true,
		SerialNumber: "urn:uuid:11111111-2222-4333-8444-555555555555",
		Timestamp:    time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC),
	})
	if err != nil {
		t.Fatal(err)
	}

	goldenPath := filepath.Join("testdata", "export.anon.cdx.json.golden")
	if os.Getenv("UPDATE_GOLDEN") == "1" {
		if err := os.WriteFile(goldenPath, got, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(goldenPath)
	if err != nil {
		t.Fatalf("reading golden %s: %v", goldenPath, err)
	}
	if strings.ReplaceAll(string(got), "\r\n", "\n") != strings.ReplaceAll(string(want), "\r\n", "\n") {
		t.Errorf("anonymized CBOM golden mismatch:\n%s", got)
	}

	s := string(got)
	for _, leak := range []string{"portatil-ana", "/Users/ana", "ana/"} {
		if strings.Contains(s, leak) {
			t.Errorf("anonymized CBOM leaks %q", leak)
		}
	}
	if !strings.Contains(s, `"name": "equipo-anonimo"`) || !strings.Contains(s, "~/Applications/Tool.app/Contents/MacOS/Tool") {
		t.Errorf("anonymized CBOM lacks the anonymous host or the ~ path")
	}
	if !strings.Contains(s, `"name": "pqc-monitor:anonymized",
        "value": "true"`) {
		t.Errorf("anonymized CBOM lacks pqc-monitor:anonymized=true")
	}

	// Apart from host, paths, app bom-refs and the anonymized flag, the inventory is identical.
	var a, b cdxBOM
	if err := json.Unmarshal(plain, &a); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(got, &b); err != nil {
		t.Fatal(err)
	}
	if len(a.Components) != len(b.Components) || len(a.Dependencies) != len(b.Dependencies) {
		t.Fatalf("anonymization changed the inventory size: %d/%d components, %d/%d dependencies",
			len(a.Components), len(b.Components), len(a.Dependencies), len(b.Dependencies))
	}
	names := func(d cdxBOM) []string {
		var out []string
		for _, c := range d.Components {
			out = append(out, c.Type+":"+c.Name+":"+c.Version)
		}
		sort.Strings(out)
		return out
	}
	if strings.Join(names(a), "|") != strings.Join(names(b), "|") {
		t.Errorf("anonymization changed component names/versions")
	}
}
