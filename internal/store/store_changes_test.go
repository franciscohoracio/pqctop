package store

import (
	"testing"

	"pqc-monitor/internal/model"
	"pqc-monitor/internal/names"
)

func TestStoreGoRuntimePreservedWithObservedHandshakes(t *testing.T) {
	st := New()
	defer st.Close()

	st.UpsertConnections([]model.Connection{
		{PID: 1, AppName: "rclone", Executable: "/bin/rclone", RemoteIP: "203.0.113.1", RemotePort: 443, Active: true},
		{PID: 2, AppName: "rclone", Executable: "/bin/rclone", RemoteIP: "203.0.113.2", RemotePort: 443, Active: true},
	})
	tmpl := model.Connection{PID: 1, AppName: "rclone", Executable: "/bin/rclone", RemoteIP: "203.0.113.1", RemotePort: 443}

	// Observed capability established first, then runtime metadata merged without losing observation.
	st.RecordObservation(tmpl, model.Observation{Protocol: "tls", Transport: model.TransportTCP, ClientOfferedPQC: true})
	st.SetClientCapability("/bin/rclone", "rclone", "tls", model.ClientCapability{
		Protocol: "tls", Support: model.ClientNoSoporta, Confidence: model.ClientConfidenceMedia,
		Source: "Go 1.22", Version: "1.68.2", Runtime: "Go", RuntimeVersion: "1.22", RuntimeMinVersion: "1.24",
	})

	// A new observation calls applyObservedClientLocked and must keep the runtime fields.
	st.RecordObservation(tmpl, model.Observation{Protocol: "tls", Transport: model.TransportTCP, ClientOfferedPQC: false})
	for _, c := range st.Snapshot().Connections {
		if c.Executable != "/bin/rclone" {
			continue
		}
		if c.Client.Confidence != model.ClientConfidenceObservada {
			t.Errorf("confidence = %q, want observada", c.Client.Confidence)
		}
		if c.Client.Runtime != "Go" || c.Client.RuntimeVersion != "1.22" || c.Client.RuntimeMinVersion != "1.24" {
			t.Errorf("runtime fields lost: %+v", c.Client)
		}
	}
}

func TestStoreNamePrecedenceUsuario(t *testing.T) {
	if !(nameSourceRank(model.NameSourceSNIObservado) > nameSourceRank(model.NameSourceDNSObservado) &&
		nameSourceRank(model.NameSourceDNSObservado) > nameSourceRank(model.NameSourceUsuario) &&
		nameSourceRank(model.NameSourceUsuario) > nameSourceRank(model.NameSourceDNSCache) &&
		nameSourceRank(model.NameSourceDNSCache) > nameSourceRank(model.NameSourcePTR) &&
		nameSourceRank(model.NameSourcePTR) > nameSourceRank(model.NameSourceCertificado)) {
		t.Fatalf("unexpected name source rank order")
	}

	newConn := func() *Store {
		st := New()
		st.UpsertConnections([]model.Connection{{PID: 1, AppName: "a", Executable: "/bin/a", RemoteIP: "1.1.1.1", RemotePort: 443, Active: true}})
		return st
	}
	src := func(st *Store) (string, model.NameSource, model.NameConfidence) {
		c := st.Snapshot().Connections[0]
		return c.Hostname, c.NameSource, c.NameConfidence
	}

	// usuario replaces certificado, ptr and dns-cache.
	for _, lower := range []model.NameSource{model.NameSourceCertificado, model.NameSourcePTR, model.NameSourceDNSCache} {
		st := newConn()
		st.SetHostname("1.1.1.1", names.ResolvedName{Hostname: "old.example.com", Source: lower})
		st.SetHostname("1.1.1.1", names.ResolvedName{Hostname: "api.example.com", Source: model.NameSourceUsuario, Confidence: model.NameConfidenceAlta})
		if h, s, c := src(st); h != "api.example.com" || s != model.NameSourceUsuario || c != model.NameConfidenceAlta {
			t.Errorf("usuario did not replace %s: %q %s %s", lower, h, s, c)
		}
		st.Close()
	}

	// Lower-priority dns-cache/ptr/cert never replace usuario; observed SNI and DNS do.
	st := newConn()
	defer st.Close()
	st.SetHostname("1.1.1.1", names.ResolvedName{Hostname: "api.example.com", Source: model.NameSourceUsuario, Confidence: model.NameConfidenceAproximada})
	for _, lower := range []model.NameSource{model.NameSourceDNSCache, model.NameSourcePTR, model.NameSourceCertificado} {
		st.SetHostname("1.1.1.1", names.ResolvedName{Hostname: "lower.example.com", Source: lower})
		if h, s, _ := src(st); h != "api.example.com" || s != model.NameSourceUsuario {
			t.Fatalf("%s replaced usuario: %q (%s)", lower, h, s)
		}
	}
	st.SetHostname("1.1.1.1", names.ResolvedName{Hostname: "www.example.com", Source: model.NameSourceDNSObservado, Confidence: model.NameConfidenceAlta})
	if h, s, _ := src(st); h != "www.example.com" || s != model.NameSourceDNSObservado {
		t.Fatalf("dns-observado did not replace usuario: %q (%s)", h, s)
	}
	st.SetHostname("1.1.1.1", names.ResolvedName{Hostname: "sni.example.com", Source: model.NameSourceSNIObservado, Confidence: model.NameConfidenceAlta})
	if h, s, _ := src(st); h != "sni.example.com" || s != model.NameSourceSNIObservado {
		t.Fatalf("sni-observado did not replace: %q (%s)", h, s)
	}
}

func TestStoreApplyProbeToDestination(t *testing.T) {
	st := New()
	defer st.Close()
	st.UpsertConnections([]model.Connection{
		{PID: 1, AppName: "app", Executable: "/bin/app", RemoteIP: "203.0.113.10", RemotePort: 443, Active: true,
			Client: model.ClientCapability{Support: model.ClientSoporta}},
	})
	res := model.ProbeResult{
		Host: "203.0.113.10", Port: 443, Transport: model.TransportTCP, Protocol: "tls",
		TLSVersion: model.TLSVersion13, CurveID: model.CurveX25519MLKEM768, CurveName: "X25519MLKEM768",
		Certificate: &model.CertInfo{DNSNames: []string{"api.example.com"}, Valid: true},
	}
	if !st.ApplyProbeToDestination("203.0.113.10", 443, model.TransportTCP, "api.example.com", res) {
		t.Fatalf("ApplyProbeToDestination returned false")
	}
	c := st.Snapshot().Connections[0]
	if c.Hostname != "api.example.com" || c.NameSource != model.NameSourceUsuario || c.NameConfidence != model.NameConfidenceAlta {
		t.Errorf("name = %q %s %s, want api.example.com usuario alta", c.Hostname, c.NameSource, c.NameConfidence)
	}
	if c.Probe == nil || c.Probe.ServerState != model.ServerStatePQC || c.Verdict != model.VerdictProtegida || c.Evidence != model.EvidenceEstimada {
		t.Errorf("probe/verdict not applied: probe=%+v verdict=%q evidence=%q", c.Probe, c.Verdict, c.Evidence)
	}

	// Failed probe leaves name, probe and verdict untouched.
	before := st.Snapshot().Connections[0]
	failed := model.ProbeResult{Host: "203.0.113.10", Port: 443, Protocol: "tls", Error: "error: timeout"}
	if st.ApplyProbeToDestination("203.0.113.10", 443, model.TransportTCP, "other.example.com", failed) {
		t.Errorf("failed probe should not apply")
	}
	after := st.Snapshot().Connections[0]
	if after.Hostname != before.Hostname || after.NameSource != before.NameSource || after.Verdict != before.Verdict || after.Probe == nil || after.Probe.Error != "" {
		t.Errorf("failed probe changed connection: %+v", after)
	}

	// Without a valid certificate the applied name has approximate confidence.
	st.UpsertConnections([]model.Connection{
		{PID: 2, AppName: "ssh", Executable: "/usr/bin/ssh", RemoteIP: "203.0.113.20", RemotePort: 22, Active: true},
	})
	sshRes := model.ProbeResult{Host: "203.0.113.20", Port: 22, Protocol: "ssh", SSHKEXAlgorithms: []string{"mlkem768x25519-sha256"}}
	if !st.ApplyProbeToDestination("203.0.113.20", 22, model.TransportTCP, "git.example.com", sshRes) {
		t.Fatalf("SSH apply returned false")
	}
	for _, sc := range st.Snapshot().Connections {
		if sc.RemoteIP == "203.0.113.20" && (sc.NameConfidence != model.NameConfidenceAproximada || sc.NameSource != model.NameSourceUsuario) {
			t.Errorf("SSH name confidence = %s source=%s, want aproximada/usuario", sc.NameConfidence, sc.NameSource)
		}
	}

	// A connection with a better observed name keeps its name and probe.
	st.UpsertConnections([]model.Connection{
		{PID: 3, AppName: "better", Executable: "/bin/better", RemoteIP: "203.0.113.30", RemotePort: 443, Active: true,
			Hostname: "sni.example.com", NameSource: model.NameSourceSNIObservado, NameConfidence: model.NameConfidenceAlta,
			Probe: &model.ProbeResult{Protocol: "tls", TLSVersion: model.TLSVersion13, CurveID: 0x001d}},
		{PID: 4, AppName: "plain", Executable: "/bin/plain", RemoteIP: "203.0.113.30", RemotePort: 443, Active: true},
	})
	pqc := model.ProbeResult{Protocol: "tls", TLSVersion: model.TLSVersion13, CurveID: model.CurveX25519MLKEM768,
		Certificate: &model.CertInfo{Valid: true}}
	if !st.ApplyProbeToDestination("203.0.113.30", 443, model.TransportTCP, "api.example.com", pqc) {
		t.Fatalf("partial apply returned false")
	}
	for _, sc := range st.Snapshot().Connections {
		if sc.RemoteIP != "203.0.113.30" {
			continue
		}
		if sc.Executable == "/bin/better" {
			if sc.Hostname != "sni.example.com" || sc.NameSource != model.NameSourceSNIObservado || sc.Probe == nil || sc.Probe.ServerState != model.ServerStateClasico || sc.Verdict != model.VerdictSinPQCProveedor {
				t.Errorf("better connection changed: %+v", sc)
			}
		} else if sc.Hostname != "api.example.com" || sc.NameSource != model.NameSourceUsuario {
			t.Errorf("plain connection not updated: %+v", sc)
		}
	}
}

func TestStoreIndeterminateCauseAndAction(t *testing.T) {
	st := New()
	defer st.Close()
	st.UpsertConnections([]model.Connection{
		{PID: 1, AppName: "app", Executable: "/bin/app", RemoteIP: "203.0.113.40", RemotePort: 9000, Active: true},
	})
	st.SetProbeResult("203.0.113.40", 9000, model.ProbeResult{Port: 9000, ServerState: model.ServerStateNoAuditado, Reason: "puerto 9000 no auditado"})
	c := st.Snapshot().Connections[0]
	if c.Verdict != model.VerdictIndeterminado || c.IndeterminateCause != model.CauseNoAuditado {
		t.Fatalf("cause = %q verdict=%q, want no-auditado/indeterminado", c.IndeterminateCause, c.Verdict)
	}
	if c.Action == "" || !containsAll(c.Action, "9000", "prueba manual") {
		t.Errorf("action = %q", c.Action)
	}

	st.SetProbeResult("203.0.113.40", 9000, model.ProbeResult{Protocol: "tls", SNIRequired: true, Reason: "rechazo sin SNI"})
	c = st.Snapshot().Connections[0]
	if c.IndeterminateCause != model.CauseFaltaNombre {
		t.Errorf("SNI cause = %q, want falta-nombre", c.IndeterminateCause)
	}

	st.SetProbeResult("203.0.113.40", 9000, model.ProbeResult{Protocol: "tls", TLSVersion: model.TLSVersion13, CurveID: model.CurveX25519MLKEM768})
	c = st.Snapshot().Connections[0]
	if c.Verdict == model.VerdictIndeterminado || c.IndeterminateCause != "" {
		t.Errorf("non-indeterminate connection carries cause %q (verdict %q)", c.IndeterminateCause, c.Verdict)
	}
}

func containsAll(s string, subs ...string) bool {
	for _, sub := range subs {
		found := false
		for i := 0; i+len(sub) <= len(s); i++ {
			if s[i:i+len(sub)] == sub {
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}
	return true
}
