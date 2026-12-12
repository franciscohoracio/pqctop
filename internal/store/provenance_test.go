package store

import (
	"testing"
	"time"

	"pqc-monitor/internal/model"
)

type fakeClock struct{ t time.Time }

func (c *fakeClock) now() time.Time { return c.t }

func at(h, m int) time.Time { return time.Date(2026, 12, 12, h, m, 0, 0, time.UTC) }

func TestCaptureHistoryActivatedThenDeactivated(t *testing.T) {
	clk := &fakeClock{t: at(10, 0)}
	st := New(WithClock(clk.now))
	defer st.Close()

	st.SetCaptureStatus(model.CaptureStatus{State: model.CaptureStateActiva, Interfaces: []string{"en0"}})
	clk.t = at(10, 5)
	// Metric/CPU-warning refreshes while active must not open new periods.
	st.SetCaptureStatus(model.CaptureStatus{State: model.CaptureStateActiva, Interfaces: []string{"en0", "utun4"}, CPUWarning: true})
	clk.t = at(10, 12)
	st.SetCaptureStatus(model.CaptureStatus{State: model.CaptureStateDesactivada})
	clk.t = at(10, 15)

	snap := st.Snapshot()
	if snap.Capture.State != model.CaptureStateDesactivada {
		t.Fatalf("capture.state = %q, want desactivada (live state)", snap.Capture.State)
	}
	h := snap.Provenance.Capture
	if !h.EverActive || len(h.Periods) != 1 {
		t.Fatalf("history = %+v, want one period", h)
	}
	p := h.Periods[0]
	if !p.Start.Equal(at(10, 0)) || p.End == nil || !p.End.Equal(at(10, 12)) {
		t.Fatalf("period = %+v, want 10:00-10:12", p)
	}
	if len(p.Interfaces) != 2 {
		t.Fatalf("interfaces = %v, want refreshed list", p.Interfaces)
	}
	if h.ActiveSeconds != 12*60 {
		t.Fatalf("ActiveSeconds = %d, want 720", h.ActiveSeconds)
	}
}

func TestCaptureHistoryOpenPeriodCountsUntilSnapshot(t *testing.T) {
	clk := &fakeClock{t: at(9, 0)}
	st := New(WithClock(clk.now))
	defer st.Close()

	st.SetCaptureStatus(model.CaptureStatus{State: model.CaptureStateActiva, Interfaces: []string{"en0"}})
	clk.t = at(9, 3)
	snap := st.Snapshot()
	h := snap.Provenance.Capture
	if len(h.Periods) != 1 || h.Periods[0].End != nil {
		t.Fatalf("expected one open period, got %+v", h.Periods)
	}
	if h.ActiveSeconds != 180 {
		t.Fatalf("ActiveSeconds = %d, want 180", h.ActiveSeconds)
	}
}

func TestCaptureHistoryNeverActive(t *testing.T) {
	st := New(WithClock((&fakeClock{t: at(8, 0)}).now))
	defer st.Close()
	h := st.Snapshot().Provenance.Capture
	if h.EverActive || len(h.Periods) != 0 || h.ActiveSeconds != 0 {
		t.Fatalf("history = %+v, want empty", h)
	}
}

func TestCaptureHistoryUnavailableKeepsReason(t *testing.T) {
	st := New(WithClock((&fakeClock{t: at(8, 0)}).now))
	defer st.Close()
	st.SetCaptureStatus(model.CaptureStatus{State: model.CaptureStateNoDisponible, Reason: "Npcap no instalado"})
	h := st.Snapshot().Provenance.Capture
	if h.EverActive || len(h.Periods) != 0 || h.LastUnavailableReason != "Npcap no instalado" {
		t.Fatalf("history = %+v", h)
	}
}

func TestCaptureHistoryBoundedPeriods(t *testing.T) {
	clk := &fakeClock{t: at(0, 0)}
	st := New(WithClock(clk.now))
	defer st.Close()
	for i := 0; i < model.MaxCapturePeriods+10; i++ {
		st.SetCaptureStatus(model.CaptureStatus{State: model.CaptureStateActiva})
		clk.t = clk.t.Add(time.Minute)
		st.SetCaptureStatus(model.CaptureStatus{State: model.CaptureStateDesactivada})
		clk.t = clk.t.Add(time.Minute)
	}
	h := st.Snapshot().Provenance.Capture
	if len(h.Periods) != model.MaxCapturePeriods {
		t.Fatalf("periods = %d, want %d", len(h.Periods), model.MaxCapturePeriods)
	}
	// Trimmed periods still count towards total active time.
	if want := int64((model.MaxCapturePeriods + 10) * 60); h.ActiveSeconds != want {
		t.Fatalf("ActiveSeconds = %d, want %d", h.ActiveSeconds, want)
	}
}

func conn(app, ip string, port uint16, transport string, ev model.Evidence, probe *model.ProbeResult) model.Connection {
	c := model.Connection{
		PID: 1, AppName: app, Executable: "/bin/" + app, RemoteIP: ip, RemotePort: port,
		Transport: transport, Probe: probe, Active: true,
	}
	if ev == model.EvidenceObservada {
		// The store derives evidence from a negotiated observation.
		c.Observation = &model.Observation{
			Transport: transport, Protocol: "tls", TLSVersion: model.TLSVersion13,
			SelectedGroupID: model.CurveX25519MLKEM768, SelectedGroup: "X25519MLKEM768",
		}
	}
	return c
}

func TestProvenanceEvidenceAndProbeCounts(t *testing.T) {
	clk := &fakeClock{t: at(12, 0)}
	st := New(WithClock(clk.now))
	defer st.Close()

	ok := func(state model.ServerState, when time.Time) *model.ProbeResult {
		curve := uint16(0x001d) // X25519 -> clasico
		if state == model.ServerStatePQC {
			curve = model.CurveX25519MLKEM768
		}
		return &model.ProbeResult{Protocol: "tls", TLSVersion: model.TLSVersion13, CurveID: curve, ProbedAt: when}
	}
	var conns []model.Connection
	// 3 apps -> same TCP destination: counts once.
	for _, app := range []string{"a", "b", "c"} {
		conns = append(conns, conn(app, "1.1.1.1", 443, "tcp", model.EvidenceObservada, ok(model.ServerStatePQC, at(11, 0))))
	}
	// Same IP:port over QUIC is a different destination.
	conns = append(conns, conn("a", "1.1.1.1", 443, "quic", model.EvidenceEstimada, ok(model.ServerStateClasico, at(10, 30))))
	conns = append(conns, conn("a", "2.2.2.2", 22, "tcp", model.EvidenceEstimada, &model.ProbeResult{Protocol: "ssh", Error: "timeout", ServerState: model.ServerStateDesconocido, ProbedAt: at(11, 30)}))
	conns = append(conns, conn("a", "3.3.3.3", 8080, "tcp", model.EvidenceEstimada, &model.ProbeResult{ServerState: model.ServerStateNoAuditado}))
	conns = append(conns, conn("a", "4.4.4.4", 80, "tcp", model.EvidenceEstimada, &model.ProbeResult{ServerState: model.ServerStateTextoClaro, ProbedAt: at(9, 0)}))
	conns = append(conns, conn("a", "5.5.5.5", 443, "tcp", model.EvidenceEstimada, nil))
	// One destination with mixed results: the worst (error) wins.
	conns = append(conns, conn("a", "6.6.6.6", 443, "tcp", model.EvidenceEstimada, ok(model.ServerStatePQC, at(11, 0))))
	conns = append(conns, conn("b", "6.6.6.6", 443, "tcp", model.EvidenceEstimada, &model.ProbeResult{Error: "reset", ServerState: model.ServerStateDesconocido, ProbedAt: at(11, 0)}))
	st.UpsertConnections(conns)

	snap := st.Snapshot()
	prov := snap.Provenance
	if prov.Evidence.Observed != 3 || prov.Evidence.Estimated != len(snap.Connections)-3 {
		t.Fatalf("evidence = %+v (total %d)", prov.Evidence, len(snap.Connections))
	}
	if prov.Evidence.Observed+prov.Evidence.Estimated != snap.Summary.TotalConnections {
		t.Fatalf("evidence counts %+v do not add up to %d", prov.Evidence, snap.Summary.TotalConnections)
	}
	want := model.ProbeCounts{Probed: 2, ByPort: 1, NotAudited: 1, Error: 2, Pending: 1}
	got := prov.Probes
	got.OldestProbeAt = nil
	if got != want {
		t.Fatalf("probe counts = %+v, want %+v", got, want)
	}
	// Oldest real probe is 10:30 (the 09:00 plaintext port classification is not a probe).
	if prov.Probes.OldestProbeAt == nil || !prov.Probes.OldestProbeAt.Equal(at(10, 30)) {
		t.Fatalf("oldest probe = %v, want 10:30", prov.Probes.OldestProbeAt)
	}
}
