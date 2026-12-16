package store

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"pqc-monitor/internal/model"
	"pqc-monitor/internal/names"
)

func TestStoreDebounce50ChangesProduceSingleEvent(t *testing.T) {
	st := New(WithDebounce(250 * time.Millisecond))
	defer st.Close()

	ch, unsub := st.Subscribe()
	defer unsub()

	// Perform 50 distinct mutations over ~100ms.
	for i := 0; i < 50; i++ {
		st.UpsertConnections([]model.Connection{
			{
				PID:        int32(1000 + i),
				AppName:    "chrome",
				Executable: "/bin/chrome",
				RemoteIP:   fmt.Sprintf("198.51.100.%d", i+1),
				RemotePort: 443,
				Active:     true,
				FirstSeen:  time.Now(),
				LastSeen:   time.Now(),
			},
		})
		time.Sleep(2 * time.Millisecond)
	}

	// Expect exactly 1 grouped event within 500ms, containing all 50 connections.
	var received []model.Snapshot
	timeout := time.After(600 * time.Millisecond)
	for {
		select {
		case snap := <-ch:
			received = append(received, snap)
		case <-timeout:
			goto done
		}
	}

done:
	if len(received) != 1 {
		t.Fatalf("expected 1 debounced event for 50 changes in 100ms, got %d", len(received))
	}
	if len(received[0].Connections) != 50 {
		t.Errorf("expected snapshot to include all 50 connections, got %d", len(received[0].Connections))
	}
}

func TestStoreRecalculatesVerdictsAndCertHostnameFallback(t *testing.T) {
	st := New()
	defer st.Close()

	now := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
	st.UpsertConnections([]model.Connection{
		{
			PID:        100,
			AppName:    "chrome",
			Executable: "/bin/chrome",
			RemoteIP:   "1.1.1.1",
			RemotePort: 443,
			Active:     true,
			FirstSeen:  now,
			LastSeen:   now,
		},
	})

	// Before probe: indeterminado.
	snap := st.Snapshot()
	if snap.Connections[0].Verdict != model.VerdictIndeterminado {
		t.Fatalf("initial verdict = %q, want indeterminado", snap.Connections[0].Verdict)
	}

	// Probe returns PQC + certificate SAN -> verdict becomes servidor-listo and hostname populated from cert.
	st.SetProbeResult("1.1.1.1", 443, model.ProbeResult{
		Host:       "1.1.1.1",
		Port:       443,
		Protocol:   "tls",
		TLSVersion: model.TLSVersion13,
		CurveID:    model.CurveX25519MLKEM768,
		CurveName:  "X25519MLKEM768",
		Certificate: &model.CertInfo{
			DNSNames: []string{"cloudflare.com"},
			Valid:    true,
		},
	})

	snap = st.Snapshot()
	if snap.Connections[0].Verdict != model.VerdictServidorListo {
		t.Errorf("verdict after PQC probe = %q, want servidor-listo", snap.Connections[0].Verdict)
	}
	if snap.Connections[0].Hostname != "cloudflare.com" || snap.Connections[0].NameSource != model.NameSourceCertificado {
		t.Errorf("expected certificate hostname fallback, got host=%q src=%q", snap.Connections[0].Hostname, snap.Connections[0].NameSource)
	}

	// Client capability resolved to soporta -> verdict becomes protegida and protected % becomes 100.
	st.SetClientCapability("/bin/chrome", "chrome", "tls", model.ClientCapability{
		Protocol:   "tls",
		Support:    model.ClientSoporta,
		Confidence: model.ClientConfidenceAlta,
		AppName:    "Google Chrome",
		Version:    "131.0.6778.85",
		MinVersion: "131",
		Source:     "https://chromestatus.com/feature/5257822742249472",
	})

	snap = st.Snapshot()
	if snap.Connections[0].Verdict != model.VerdictProtegida {
		t.Errorf("verdict after client cap = %q, want protegida", snap.Connections[0].Verdict)
	}
	if snap.Summary.ProtectedPercent != 100 || snap.Summary.CoveragePercent != 100 {
		t.Errorf("unexpected summary: %+v", snap.Summary)
	}
	if len(snap.Apps) != 1 || snap.Apps[0].AppName != "Google Chrome" {
		t.Errorf("unexpected apps aggregation: %+v", snap.Apps)
	}
}

func TestKeyForVariants(t *testing.T) {
	k1 := KeyFor(model.Connection{Executable: "/bin/curl", AppName: "curl", RemoteIP: "1.1.1.1", RemotePort: 443})
	if k1.App != "/bin/curl" {
		t.Errorf("expected Executable key, got %+v", k1)
	}

	k2 := KeyFor(model.Connection{PID: 77, NoAccess: true, AppName: "sin acceso", RemoteIP: "1.1.1.1", RemotePort: 443})
	if k2.App != "sin acceso:77" {
		t.Errorf("expected sin acceso:77 key, got %+v", k2)
	}

	k3 := KeyFor(model.Connection{AppName: "safari", RemoteIP: "1.1.1.1", RemotePort: 443})
	if k3.App != "safari" {
		t.Errorf("expected AppName fallback key, got %+v", k3)
	}
}

func TestStoreUpsertMergeUpdatesAndClock(t *testing.T) {
	t0 := time.Date(2026, 12, 12, 10, 0, 0, 0, time.UTC)
	t1 := t0.Add(10 * time.Second)
	tEarlier := t0.Add(-5 * time.Second)

	st := New(WithClock(func() time.Time { return t1 }))
	defer st.Close()

	added := st.UpsertConnections([]model.Connection{
		{
			PID:        100,
			AppName:    "app",
			Executable: "",
			RemoteIP:   "198.51.100.1",
			RemotePort: 443,
			Active:     true,
			FirstSeen:  t0,
			LastSeen:   t0,
		},
	})
	if len(added) != 1 {
		t.Fatalf("expected 1 added key, got %d", len(added))
	}

	// Update existing connection (same key because Executable is empty -> key uses AppName "app").
	added = st.UpsertConnections([]model.Connection{
		{
			PID:            105,
			AppName:        "app",
			RemoteIP:       "198.51.100.1",
			RemotePort:     443,
			Hostname:       "api.example.test",
			NameSource:     model.NameSourcePTR,
			NameConfidence: model.NameConfidenceAproximada,
			Active:         false,
			FirstSeen:      tEarlier,
			LastSeen:       t1,
			Probe: &model.ProbeResult{
				Host:       "198.51.100.1",
				Port:       443,
				Protocol:   "tls",
				TLSVersion: model.TLSVersion13,
				CurveID:    model.CurveX25519MLKEM768,
			},
			Client: model.ClientCapability{
				Protocol: "tls",
				Support:  model.ClientSoporta,
				AppName:  "Example App",
				Source:   "kb",
			},
		},
	})
	if len(added) != 0 {
		t.Fatalf("expected 0 new keys on update, got %d", len(added))
	}

	snap := st.Snapshot()
	if !snap.GeneratedAt.Equal(t1) {
		t.Errorf("GeneratedAt = %v, want %v", snap.GeneratedAt, t1)
	}
	if len(snap.Connections) != 1 {
		t.Fatalf("expected 1 connection, got %d", len(snap.Connections))
	}
	c := snap.Connections[0]
	if c.PID != 105 || c.Active || !c.FirstSeen.Equal(tEarlier) || !c.LastSeen.Equal(t1) {
		t.Errorf("unexpected updated dynamic fields: %+v", c)
	}
	if c.Hostname != "api.example.test" || c.Verdict != model.VerdictProtegida {
		t.Errorf("unexpected enriched fields: host=%q verdict=%q", c.Hostname, c.Verdict)
	}
}

func TestStoreSetHostnamePrecedence(t *testing.T) {
	st := New()
	defer st.Close()

	st.UpsertConnections([]model.Connection{
		{PID: 1, AppName: "a", Executable: "/bin/a", RemoteIP: "1.1.1.1", RemotePort: 443, Active: true},
		{PID: 2, AppName: "b", Executable: "/bin/b", RemoteIP: "8.8.8.8", RemotePort: 443, Active: true},
	})

	// Empty / whitespace hostname is ignored.
	st.SetHostname("1.1.1.1", names.ResolvedName{Hostname: "   ", Source: model.NameSourceDNSCache})
	if got := st.Snapshot().Connections[0].Hostname; got != "" {
		t.Fatalf("expected blank hostname to be ignored, got %q", got)
	}

	// 1. Certificado sets hostname when empty.
	st.SetHostname("1.1.1.1", names.ResolvedName{
		Hostname:   "cert.example.test",
		Source:     model.NameSourceCertificado,
		Confidence: model.NameConfidenceAproximada,
	})
	// 2. PTR replaces certificado.
	st.SetHostname("1.1.1.1", names.ResolvedName{
		Hostname:   "ptr.example.test",
		Source:     model.NameSourcePTR,
		Confidence: model.NameConfidenceAproximada,
	})
	// 3. DNS cache replaces PTR.
	st.SetHostname("1.1.1.1", names.ResolvedName{
		Hostname:   "dns.example.test",
		Source:     model.NameSourceDNSCache,
		Confidence: model.NameConfidenceAlta,
	})
	// 4. Lower-priority certificado / PTR must NOT overwrite dns-cache.
	st.SetHostname("1.1.1.1", names.ResolvedName{
		Hostname:   "downgrade.example.test",
		Source:     model.NameSourcePTR,
		Confidence: model.NameConfidenceAproximada,
	})
	st.SetHostname("1.1.1.1", names.ResolvedName{
		Hostname:   "cert-downgrade.example.test",
		Source:     model.NameSourceCertificado,
		Confidence: model.NameConfidenceAproximada,
	})

	for _, c := range st.Snapshot().Connections {
		if c.RemoteIP == "1.1.1.1" {
			if c.Hostname != "dns.example.test" || c.NameSource != model.NameSourceDNSCache || c.NameConfidence != model.NameConfidenceAlta {
				t.Errorf("unexpected hostname state for 1.1.1.1: host=%q src=%q conf=%q", c.Hostname, c.NameSource, c.NameConfidence)
			}
		}
		if c.RemoteIP == "8.8.8.8" && c.Hostname != "" {
			t.Errorf("unexpected hostname leak to 8.8.8.8: %q", c.Hostname)
		}
	}

	// Verify rank ordering helper directly.
	if !(nameSourceRank(model.NameSourceDNSCache) > nameSourceRank(model.NameSourcePTR) &&
		nameSourceRank(model.NameSourcePTR) > nameSourceRank(model.NameSourceCertificado) &&
		nameSourceRank(model.NameSourceCertificado) > nameSourceRank("")) {
		t.Errorf("unexpected nameSourceRank ordering")
	}
}

func TestStoreSetHostnameDNSObservado(t *testing.T) {
	st := New()
	defer st.Close()

	st.UpsertConnections([]model.Connection{
		{PID: 1, AppName: "a", Executable: "/bin/a", RemoteIP: "1.1.1.1", RemotePort: 443, Active: true},
	})
	host := func() (string, model.NameSource) {
		c := st.Snapshot().Connections[0]
		return c.Hostname, c.NameSource
	}
	observed := func(name string) names.ResolvedName {
		return names.ResolvedName{Hostname: name, Source: model.NameSourceDNSObservado, Confidence: model.NameConfidenceAlta}
	}

	// dns-observado replaces certificado, ptr and dns-cache.
	for _, lower := range []model.NameSource{model.NameSourceCertificado, model.NameSourcePTR, model.NameSourceDNSCache} {
		st2 := New()
		st2.UpsertConnections([]model.Connection{{PID: 1, AppName: "a", Executable: "/bin/a", RemoteIP: "2.2.2.2", RemotePort: 443, Active: true}})
		st2.SetHostname("2.2.2.2", names.ResolvedName{Hostname: "old.example.com", Source: lower})
		st2.SetHostname("2.2.2.2", observed("www.youtube.com"))
		if c := st2.Snapshot().Connections[0]; c.Hostname != "www.youtube.com" || c.NameSource != model.NameSourceDNSObservado {
			t.Errorf("dns-observado did not replace %s: %+v", lower, c)
		}
		st2.Close()
	}

	// A second observed name for the same (shared) IP does not rename the connection.
	st.SetHostname("1.1.1.1", observed("www.google.com"))
	st.SetHostname("1.1.1.1", observed("fonts.gstatic.com"))
	if h, src := host(); h != "www.google.com" || src != model.NameSourceDNSObservado {
		t.Fatalf("shared IP renamed the connection: %q (%s)", h, src)
	}

	// Lower sources never replace dns-observado; sni-observado does, and dns-observado never undoes it.
	st.SetHostname("1.1.1.1", names.ResolvedName{Hostname: "dns.example.com", Source: model.NameSourceDNSCache})
	if h, _ := host(); h != "www.google.com" {
		t.Fatalf("dns-cache replaced dns-observado: %q", h)
	}
	st.SetHostname("1.1.1.1", names.ResolvedName{Hostname: "mail.google.com", Source: model.NameSourceSNIObservado})
	st.SetHostname("1.1.1.1", observed("www.google.com"))
	if h, src := host(); h != "mail.google.com" || src != model.NameSourceSNIObservado {
		t.Fatalf("dns-observado replaced sni-observado: %q (%s)", h, src)
	}
}

func TestStoreSetClientCapabilityProtocolAndAppMatching(t *testing.T) {
	st := New()
	defer st.Close()

	st.UpsertConnections([]model.Connection{
		{PID: 1, AppName: "tool", Executable: "/bin/tool", RemoteIP: "1.1.1.1", RemotePort: 443, Active: true},
		{PID: 1, AppName: "tool", Executable: "/bin/tool", RemoteIP: "1.1.1.1", RemotePort: 22, Active: true},
		{PID: 2, AppName: "named-only", Executable: "", RemoteIP: "9.9.9.9", RemotePort: 443, Active: true},
	})

	st.SetProbeResult("1.1.1.1", 443, model.ProbeResult{Protocol: "tls", TLSVersion: model.TLSVersion13, CurveID: model.CurveX25519MLKEM768})
	st.SetProbeResult("1.1.1.1", 22, model.ProbeResult{Protocol: "ssh", SSHKEXAlgorithms: []string{"mlkem768x25519-sha256"}})
	st.SetProbeResult("9.9.9.9", 443, model.ProbeResult{Protocol: "tls", TLSVersion: model.TLSVersion13, CurveID: model.CurveX25519MLKEM768})

	// Update TLS capability for /bin/tool -> must NOT alter SSH connection on port 22.
	st.SetClientCapability("/bin/tool", "tool", "tls", model.ClientCapability{
		Protocol: "tls",
		Support:  model.ClientSoporta,
		Source:   "kb",
	})
	// Update by appName when exePath is empty.
	st.SetClientCapability("", "named-only", "tls", model.ClientCapability{
		Protocol: "tls",
		Support:  model.ClientNoSoporta,
		Source:   "kb",
	})

	for _, c := range st.Snapshot().Connections {
		switch {
		case c.Executable == "/bin/tool" && c.RemotePort == 443:
			if c.Verdict != model.VerdictProtegida {
				t.Errorf("tool TLS verdict = %q, want protegida", c.Verdict)
			}
		case c.Executable == "/bin/tool" && c.RemotePort == 22:
			if c.Verdict != model.VerdictServidorListo {
				t.Errorf("tool SSH verdict = %q, want servidor-listo (TLS cap must not overwrite SSH)", c.Verdict)
			}
		case c.AppName == "named-only":
			if c.Verdict != model.VerdictActualizaApp {
				t.Errorf("named-only verdict = %q, want actualiza-app", c.Verdict)
			}
		}
	}
}

func TestStoreSnapshotDeepCopySortingAndCloseLifecycle(t *testing.T) {
	st := New(WithDebounce(15 * time.Millisecond))

	st.UpsertConnections([]model.Connection{
		{PID: 1, AppName: "z-app", Executable: "/bin/z", RemoteIP: "2.2.2.2", RemotePort: 443, Active: true},
		{PID: 2, AppName: "a-app", Executable: "/bin/a", RemoteIP: "2.2.2.2", RemotePort: 8443, Active: true},
		{PID: 3, AppName: "a-app", Executable: "/bin/a", RemoteIP: "2.2.2.2", RemotePort: 443, Active: true},
		{PID: 4, AppName: "a-app", Executable: "/bin/a", RemoteIP: "1.1.1.1", RemotePort: 22, Active: true},
	})
	st.SetProbeResult("1.1.1.1", 22, model.ProbeResult{
		Protocol:             "ssh",
		SSHKEXAlgorithms:     []string{"mlkem768x25519-sha256"},
		SSHHostKeyAlgorithms: []string{"ssh-ed25519"},
	})
	st.SetProbeResult("2.2.2.2", 443, model.ProbeResult{
		Protocol:   "tls",
		TLSVersion: model.TLSVersion13,
		CurveID:    model.CurveX25519MLKEM768,
		Certificate: &model.CertInfo{
			DNSNames: []string{"original.example.test"},
		},
	})

	snap := st.Snapshot()
	// Mutate slices in returned snapshot and verify store's internal copies are untouched.
	for i := range snap.Connections {
		if snap.Connections[i].Probe != nil {
			if snap.Connections[i].Probe.Certificate != nil && len(snap.Connections[i].Probe.Certificate.DNSNames) > 0 {
				snap.Connections[i].Probe.Certificate.DNSNames[0] = "mutated"
			}
			if len(snap.Connections[i].Probe.SSHKEXAlgorithms) > 0 {
				snap.Connections[i].Probe.SSHKEXAlgorithms[0] = "mutated"
			}
			if len(snap.Connections[i].Probe.SSHHostKeyAlgorithms) > 0 {
				snap.Connections[i].Probe.SSHHostKeyAlgorithms[0] = "mutated"
			}
		}
	}

	snap2 := st.Snapshot()
	for _, c := range snap2.Connections {
		if c.RemoteIP == "2.2.2.2" && c.RemotePort == 443 {
			if c.Probe.Certificate.DNSNames[0] != "original.example.test" {
				t.Errorf("store DNSNames was mutated via snapshot copy")
			}
		}
		if c.RemoteIP == "1.1.1.1" && c.RemotePort == 22 {
			if c.Probe.SSHKEXAlgorithms[0] != "mlkem768x25519-sha256" || c.Probe.SSHHostKeyAlgorithms[0] != "ssh-ed25519" {
				t.Errorf("store SSH slices were mutated via snapshot copy")
			}
		}
	}

	// Test latest-wins delivery when a slow subscriber does not drain immediately.
	ch, unsub := st.Subscribe()
	st.UpsertConnections([]model.Connection{{PID: 9, AppName: "first", Executable: "/bin/f", RemoteIP: "198.51.100.1", RemotePort: 443}})
	time.Sleep(40 * time.Millisecond)
	st.UpsertConnections([]model.Connection{{PID: 10, AppName: "second", Executable: "/bin/s", RemoteIP: "198.51.100.2", RemotePort: 443}})
	time.Sleep(40 * time.Millisecond)

	latest := <-ch
	if len(latest.Connections) < 6 {
		t.Errorf("expected latest-wins snapshot to include both updates, got %d connections", len(latest.Connections))
	}
	unsub()
	unsub() // idempotent

	// Close stops pending timers and closes subscribers; subscribing after Close returns closed channel.
	st.UpsertConnections([]model.Connection{{PID: 11, AppName: "pending", Executable: "/bin/p", RemoteIP: "198.51.100.3", RemotePort: 443}})
	st.Close()
	st.Close() // idempotent

	closedCh, closedUnsub := st.Subscribe()
	if _, open := <-closedCh; open {
		t.Errorf("expected Subscribe after Close to return closed channel")
	}
	closedUnsub()
}

func TestStoreObservedClientCapabilityOverridesDetector(t *testing.T) {
	st := New()
	defer st.Close()
	now := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)

	// Scenario 1: Unknown app offering ML-KEM -> soporta with confianza observada.
	st.RecordObservation(model.Connection{
		PID:        10,
		AppName:    "custom-client",
		Executable: "/opt/custom-client",
		Transport:  model.TransportTCP,
		RemoteIP:   "1.1.1.1",
		RemotePort: 443,
	}, model.Observation{
		Transport:        model.TransportTCP,
		Protocol:         "tls",
		TLSVersion:       model.TLSVersion13,
		ClientOfferedPQC: true,
		SelectedGroupID:  model.CurveX25519MLKEM768,
		SelectedGroup:    "X25519MLKEM768",
		ObservedAt:       now,
	})

	snap := st.Snapshot()
	if len(snap.Connections) != 1 {
		t.Fatalf("got %d conns, want 1", len(snap.Connections))
	}
	c := snap.Connections[0]
	if c.Client.Support != model.ClientSoporta || c.Client.Confidence != model.ClientConfidenceObservada || c.Client.Source != "observado (1 handshake)" {
		t.Errorf("unknown app observed client = %+v, want soporta/observada/1 handshake", c.Client)
	}
	if c.Verdict != model.VerdictProtegida || c.Evidence != model.EvidenceObservada || c.VerdictLabel != "Protegida (confirmada)" {
		t.Errorf("verdict = (%q, %q, %q), want protegida/observada/confirmada", c.Verdict, c.Evidence, c.VerdictLabel)
	}

	// Scenario 2: KB says soporta, but observed ClientHello offers only classical groups -> no soporta (observada).
	st.UpsertConnections([]model.Connection{
		{PID: 20, AppName: "chrome", Executable: "/bin/chrome", Transport: model.TransportTCP, RemoteIP: "2.2.2.2", RemotePort: 443, Active: true, FirstSeen: now, LastSeen: now},
	})
	st.SetClientCapability("/bin/chrome", "chrome", "tls", model.ClientCapability{
		Protocol:   "tls",
		Support:    model.ClientSoporta,
		Confidence: model.ClientConfidenceAlta,
		AppName:    "Google Chrome",
		Version:    "131.0",
		MinVersion: "131",
		Source:     "apps.json",
	})
	st.RecordObservation(model.Connection{
		PID:        20,
		AppName:    "chrome",
		Executable: "/bin/chrome",
		Transport:  model.TransportTCP,
		RemoteIP:   "2.2.2.2",
		RemotePort: 443,
	}, model.Observation{
		Transport:        model.TransportTCP,
		Protocol:         "tls",
		TLSVersion:       model.TLSVersion13,
		ClientOfferedPQC: false,
		SelectedGroupID:  0x001d,
		SelectedGroup:    "X25519",
		ObservedAt:       now,
	})
	// Later Detector re-run must NOT overwrite observed capability!
	st.SetClientCapability("/bin/chrome", "chrome", "tls", model.ClientCapability{
		Protocol:   "tls",
		Support:    model.ClientSoporta,
		Confidence: model.ClientConfidenceAlta,
		AppName:    "Google Chrome",
		Version:    "131.0",
		Source:     "apps.json",
	})

	chromeConn, ok := st.GetConnection(ConnKey{App: "/bin/chrome", RemoteIP: "2.2.2.2", RemotePort: 443, Transport: model.TransportTCP})
	if !ok {
		t.Fatalf("missing chrome conn")
	}
	if chromeConn.Client.Support != model.ClientNoSoporta || chromeConn.Client.Confidence != model.ClientConfidenceObservada {
		t.Errorf("observed classical must override KB: got %+v", chromeConn.Client)
	}

	// Scenario 3: Mixed offers (one classical + one PQC on another destination) -> app capability becomes soporta (2 handshakes),
	// while each connection keeps its own observation!
	st.RecordObservation(model.Connection{
		PID:        20,
		AppName:    "chrome",
		Executable: "/bin/chrome",
		Transport:  model.TransportQUIC,
		RemoteIP:   "3.3.3.3",
		RemotePort: 443,
	}, model.Observation{
		Transport:        model.TransportQUIC,
		Protocol:         "tls",
		TLSVersion:       model.TLSVersion13,
		ClientOfferedPQC: true,
		SelectedGroupID:  model.CurveX25519MLKEM768,
		SelectedGroup:    "X25519MLKEM768",
		ObservedAt:       now,
	})
	c1, _ := st.GetConnection(ConnKey{App: "/bin/chrome", RemoteIP: "2.2.2.2", RemotePort: 443, Transport: model.TransportTCP})
	c2, _ := st.GetConnection(ConnKey{App: "/bin/chrome", RemoteIP: "3.3.3.3", RemotePort: 443, Transport: model.TransportQUIC})
	if c1.Client.Support != model.ClientSoporta || c1.Client.Source != "observado (2 handshakes)" {
		t.Errorf("mixed offers c1 client = %+v, want soporta / 2 handshakes", c1.Client)
	}
	if c1.Observation.ClientOfferedPQC {
		t.Errorf("c1 must keep its own classical observation")
	}
	if !c2.Observation.ClientOfferedPQC || c2.Observation.SelectedGroup != "X25519MLKEM768" {
		t.Errorf("c2 must keep its own PQC observation: %+v", c2.Observation)
	}
}

func TestStoreObservedSNIBehindCDNAndECH(t *testing.T) {
	st := New()
	defer st.Close()
	now := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)

	// Two apps connect to the same CDN IP 104.16.0.1:443 with a PTR name.
	st.UpsertConnections([]model.Connection{
		{PID: 1, AppName: "appA", Executable: "/bin/appA", Transport: model.TransportTCP, RemoteIP: "104.16.0.1", RemotePort: 443, Active: true, FirstSeen: now, LastSeen: now},
		{PID: 2, AppName: "appB", Executable: "/bin/appB", Transport: model.TransportTCP, RemoteIP: "104.16.0.1", RemotePort: 443, Active: true, FirstSeen: now, LastSeen: now},
	})
	st.SetHostname("104.16.0.1", names.ResolvedName{
		Hostname:   "cdn-edge.ptr.example",
		Source:     model.NameSourcePTR,
		Confidence: model.NameConfidenceAproximada,
	})

	// AppA's handshake has SNI api.example.com -> replaces PTR on appA, does NOT overwrite appB's PTR (CDN separation!).
	st.RecordObservation(model.Connection{
		PID: 1, AppName: "appA", Executable: "/bin/appA", Transport: model.TransportTCP, RemoteIP: "104.16.0.1", RemotePort: 443,
	}, model.Observation{
		Transport: model.TransportTCP, Protocol: "tls", TLSVersion: model.TLSVersion13,
		SNI: "api.example.com", SelectedGroupID: model.CurveX25519MLKEM768, SelectedGroup: "X25519MLKEM768", ClientOfferedPQC: true, ObservedAt: now,
	})

	connA, _ := st.GetConnection(ConnKey{App: "/bin/appA", RemoteIP: "104.16.0.1", RemotePort: 443, Transport: model.TransportTCP})
	connB, _ := st.GetConnection(ConnKey{App: "/bin/appB", RemoteIP: "104.16.0.1", RemotePort: 443, Transport: model.TransportTCP})
	if connA.Hostname != "api.example.com" || connA.NameSource != model.NameSourceSNIObservado || connA.NameConfidence != model.NameConfidenceAlta || connA.ECHFront {
		t.Errorf("connA hostname = (%q, %q, %q, ech=%v), want api.example.com/sni-observado/alta", connA.Hostname, connA.NameSource, connA.NameConfidence, connA.ECHFront)
	}
	if connB.Hostname != "cdn-edge.ptr.example" {
		t.Errorf("connB hostname was unexpectedly overwritten: %q", connB.Hostname)
	}

	// ECH ClientHello marks ECHFront = true.
	st.RecordObservation(model.Connection{
		PID: 2, AppName: "appB", Executable: "/bin/appB", Transport: model.TransportTCP, RemoteIP: "104.16.0.1", RemotePort: 443,
	}, model.Observation{
		Transport: model.TransportTCP, Protocol: "tls", TLSVersion: model.TLSVersion13,
		SNI: "cloudflare-ech.com", ECH: true, SelectedGroupID: model.CurveX25519MLKEM768, SelectedGroup: "X25519MLKEM768", ClientOfferedPQC: true, ObservedAt: now,
	})
	connB, _ = st.GetConnection(ConnKey{App: "/bin/appB", RemoteIP: "104.16.0.1", RemotePort: 443, Transport: model.TransportTCP})
	if !connB.ECHFront || connB.Hostname != "cloudflare-ech.com" {
		t.Errorf("connB ECH = (%q, ech=%v), want cloudflare-ech.com / ech=true", connB.Hostname, connB.ECHFront)
	}
}

func TestStoreRejectsInvalidObservedSNI(t *testing.T) {
	st := New()
	defer st.Close()
	now := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
	st.UpsertConnections([]model.Connection{
		{PID: 9, AppName: "app", Executable: "/bin/app", Transport: model.TransportTCP, RemoteIP: "203.0.113.9", RemotePort: 443, Active: true, FirstSeen: now, LastSeen: now},
	})
	badSNIs := []string{
		"evil\x1b[2J.example",
		"bad name.example",
		"*.wildcard.example",
		strings.Repeat("a", 64) + ".example",
	}
	for _, bad := range badSNIs {
		st.RecordObservation(model.Connection{
			PID: 9, AppName: "app", Executable: "/bin/app", Transport: model.TransportTCP, RemoteIP: "203.0.113.9", RemotePort: 443,
		}, model.Observation{
			Transport: model.TransportTCP, Protocol: "tls", TLSVersion: model.TLSVersion13,
			SNI: bad, SelectedGroupID: model.CurveX25519MLKEM768, SelectedGroup: "X25519MLKEM768", ObservedAt: now,
		})
	}
	conn, ok := st.GetConnection(ConnKey{App: "/bin/app", RemoteIP: "203.0.113.9", RemotePort: 443, Transport: model.TransportTCP})
	if !ok {
		t.Fatal("missing connection")
	}
	if conn.Hostname != "" {
		t.Errorf("invalid SNI was stored as Hostname: %q", conn.Hostname)
	}
	if conn.Observation != nil && conn.Observation.SNI != "" {
		t.Errorf("invalid SNI was stored in Observation: %q", conn.Observation.SNI)
	}

	// A valid SNI with uppercase/trailing dot is normalized and accepted.
	st.RecordObservation(model.Connection{
		PID: 9, AppName: "app", Executable: "/bin/app", Transport: model.TransportTCP, RemoteIP: "203.0.113.9", RemotePort: 443,
	}, model.Observation{
		Transport: model.TransportTCP, Protocol: "tls", TLSVersion: model.TLSVersion13,
		SNI: "API.Example.COM.", SelectedGroupID: model.CurveX25519MLKEM768, SelectedGroup: "X25519MLKEM768", ObservedAt: now,
	})
	conn, _ = st.GetConnection(ConnKey{App: "/bin/app", RemoteIP: "203.0.113.9", RemotePort: 443, Transport: model.TransportTCP})
	if conn.Hostname != "api.example.com" {
		t.Errorf("normalized SNI hostname = %q, want api.example.com", conn.Hostname)
	}
}
