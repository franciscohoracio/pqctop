package main

import (
	"context"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"pqc-monitor/internal/clientcap"
	"pqc-monitor/internal/model"
	"pqc-monitor/internal/names"
	"pqc-monitor/internal/probe"
	"pqc-monitor/internal/sockets"
	"pqc-monitor/internal/store"
)

type probeTestRig struct {
	coord *coordinator
	st    *store.Store

	mu     sync.Mutex
	conns  []sockets.RawConnection
	procs  map[int32]sockets.ProcessInfo
	probes []string // sni values seen
}

func newProbeTestRig(t *testing.T, tlsProbe func(ctx context.Context, host string, port uint16, sni string) model.ProbeResult) *probeTestRig {
	t.Helper()
	r := &probeTestRig{procs: map[int32]sockets.ProcessInfo{}}
	poller := sockets.NewPoller(
		sockets.WithConnLister(func(_ context.Context) ([]sockets.RawConnection, error) {
			r.mu.Lock()
			defer r.mu.Unlock()
			return append([]sockets.RawConnection(nil), r.conns...), nil
		}),
		sockets.WithProcInspector(func(_ context.Context, pid int32) sockets.ProcessInfo {
			r.mu.Lock()
			defer r.mu.Unlock()
			return r.procs[pid]
		}),
	)
	resolver := names.NewResolver(
		names.WithDNSCacheReader(func() map[string]string { return nil }),
		names.WithLookupBackend(fakeLookupBackend{}),
	)
	sched := probe.NewScheduler(probe.SchedulerConfig{TLSProbe: tlsProbe})
	r.st = store.New()
	t.Cleanup(r.st.Close)
	detector := clientcap.NewDetector(
		clientcap.WithOSVersionDetector(func(string) (string, string, bool) { return "", "", false }),
		clientcap.WithGoDetector(func(string) (model.ClientCapability, bool) { return model.ClientCapability{}, false }),
		clientcap.WithElectronDetector(func(string) (string, bool) { return "", false }),
	)
	r.coord = newCoordinator(poller, resolver, sched, detector, r.st)
	return r
}

func (r *probeTestRig) setConns(conns ...sockets.RawConnection) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.conns = append([]sockets.RawConnection(nil), conns...)
}

func pqcProbeResult(host string, port uint16, sni string) model.ProbeResult {
	return model.ProbeResult{
		Host: host, Port: port, Protocol: "tls", SNI: sni,
		TLSVersion: model.TLSVersion13, CurveName: "X25519MLKEM768", CurveID: model.CurveX25519MLKEM768,
		ServerState: model.ServerStatePQC,
		Certificate: &model.CertInfo{DNSNames: []string{"api.example.com"}, Valid: true},
	}
}

func TestCoordinatorProbeDestinationValidation(t *testing.T) {
	var calls atomic.Int32
	r := newProbeTestRig(t, func(_ context.Context, host string, port uint16, sni string) model.ProbeResult {
		calls.Add(1)
		return pqcProbeResult(host, port, sni)
	})

	// Destination not in session -> error without probing.
	if _, _, _, err := r.coord.ProbeDestination(context.Background(), "203.0.113.99", 443, "tcp", "api.example.com"); err == nil {
		t.Fatalf("expected error for foreign destination")
	}
	if calls.Load() != 0 {
		t.Fatalf("foreign destination triggered %d probes", calls.Load())
	}

	// Add destination then reject IP as name and invalid DNS names.
	r.setConns(sockets.RawConnection{PID: 1, RemoteIP: "203.0.113.10", RemotePort: 443, Status: "ESTABLISHED"})
	r.procs[1] = sockets.ProcessInfo{Name: "app", Executable: "/bin/app"}
	if err := r.coord.pollAndEnrichOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	calls.Store(0)
	_, _, _, err := r.coord.ProbeDestination(context.Background(), "203.0.113.10", 443, "tcp", "203.0.113.10")
	if err == nil || !strings.Contains(strings.ToLower(err.Error()), "nombre") {
		t.Errorf("IP as name error = %v, want mention of service name", err)
	}
	if _, _, _, err := r.coord.ProbeDestination(context.Background(), "203.0.113.10", 443, "tcp", "bad name!"); err == nil {
		t.Errorf("expected invalid DNS name error")
	}
	if calls.Load() != 0 {
		t.Errorf("invalid input triggered %d probes", calls.Load())
	}
}

func TestCoordinatorProbeDestinationAppliedAndPersists(t *testing.T) {
	var mu sync.Mutex
	var seen []string
	r := newProbeTestRig(t, func(_ context.Context, host string, port uint16, sni string) model.ProbeResult {
		mu.Lock()
		seen = append(seen, sni)
		mu.Unlock()
		if sni != "api.example.com" {
			return model.ProbeResult{Host: host, Port: port, Protocol: "tls", SNI: sni, SNIRequired: true, Error: "rechazo sin SNI", Reason: "el servidor rechazó el sondeo sin SNI"}
		}
		return pqcProbeResult(host, port, sni)
	})
	r.setConns(sockets.RawConnection{PID: 1, RemoteIP: "203.0.113.10", RemotePort: 443, Status: "ESTABLISHED"})
	r.procs[1] = sockets.ProcessInfo{Name: "app", Executable: "/bin/app"}
	if err := r.coord.pollAndEnrichOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	// Initial connection is indeterminate without a name.
	if c := firstConn(t, r.st); c.Verdict != model.VerdictIndeterminado || c.IndeterminateCause != model.CauseFaltaNombre {
		t.Fatalf("initial conn = verdict %q cause %q", c.Verdict, c.IndeterminateCause)
	}

	res, applied, reason, err := r.coord.ProbeDestination(context.Background(), "203.0.113.10", 443, "tcp", "api.example.com")
	if err != nil {
		t.Fatalf("ProbeDestination error: %v", err)
	}
	if !applied || res.ServerState != model.ServerStatePQC || !strings.Contains(reason, "203.0.113.10:443") {
		t.Fatalf("apply result = applied:%v reason:%q res:%+v", applied, reason, res)
	}
	c := firstConn(t, r.st)
	if c.Hostname != "api.example.com" || c.NameSource != model.NameSourceUsuario || c.NameConfidence != model.NameConfidenceAlta {
		t.Errorf("applied name = %q %s %s", c.Hostname, c.NameSource, c.NameConfidence)
	}
	if c.Verdict != model.VerdictServidorListo || c.Evidence != model.EvidenceEstimada || c.Probe == nil || c.Probe.ServerState != model.ServerStatePQC {
		t.Errorf("applied verdict = %q evidence=%q probe=%+v", c.Verdict, c.Evidence, c.Probe)
	}

	// Subsequent periodic reads keep the name and verdict (no no-SNI probe overwrites it).
	for i := 0; i < 3; i++ {
		if err := r.coord.pollAndEnrichOnce(context.Background()); err != nil {
			t.Fatal(err)
		}
		c = firstConn(t, r.st)
		if c.Hostname != "api.example.com" || c.NameSource != model.NameSourceUsuario || c.Verdict == model.VerdictIndeterminado {
			t.Errorf("periodic read %d lost applied name: %+v", i+1, c)
		}
	}

	// A second app connecting to the same destination receives the user name.
	r.setConns(
		sockets.RawConnection{PID: 1, RemoteIP: "203.0.113.10", RemotePort: 443, Status: "ESTABLISHED"},
		sockets.RawConnection{PID: 2, RemoteIP: "203.0.113.10", RemotePort: 443, Status: "ESTABLISHED"},
	)
	r.procs[2] = sockets.ProcessInfo{Name: "other", Executable: "/bin/other"}
	if err := r.coord.pollAndEnrichOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	for _, c := range r.st.Snapshot().Connections {
		if c.RemoteIP == "203.0.113.10" {
			if c.Hostname != "api.example.com" || c.NameSource != model.NameSourceUsuario {
				t.Errorf("connection %s = %q %s, want api.example.com usuario", c.Executable, c.Hostname, c.NameSource)
			}
		}
	}
}

func TestCoordinatorLateEnrichProbeDoesNotOverwriteApplied(t *testing.T) {
	started := make(chan struct{}, 1)
	release := make(chan struct{})
	r := newProbeTestRig(t, func(_ context.Context, host string, port uint16, sni string) model.ProbeResult {
		if sni == "" {
			select {
			case started <- struct{}{}:
			default:
			}
			<-release
			return model.ProbeResult{Host: host, Port: port, Protocol: "tls", Error: "error: timeout", ServerState: model.ServerStateDesconocido}
		}
		return pqcProbeResult(host, port, sni)
	})
	r.setConns(sockets.RawConnection{PID: 1, RemoteIP: "203.0.113.10", RemotePort: 443, Status: "ESTABLISHED"})
	r.procs[1] = sockets.ProcessInfo{Name: "app", Executable: "/bin/app"}

	done := make(chan error, 1)
	go func() { done <- r.coord.pollAndEnrichOnce(context.Background()) }()

	select {
	case <-started:
	case <-time.After(2 * time.Second):
		t.Fatalf("enrich probe with no SNI did not start")
	}

	res, applied, _, err := r.coord.ProbeDestination(context.Background(), "203.0.113.10", 443, "tcp", "api.example.com")
	if err != nil || !applied || res.ServerState != model.ServerStatePQC {
		t.Fatalf("apply during in-flight probe failed: applied=%v err=%v res=%+v", applied, err, res)
	}
	close(release)
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("pollAndEnrichOnce error: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("pollAndEnrichOnce did not finish")
	}

	c := firstConn(t, r.st)
	if c.Hostname != "api.example.com" || c.NameSource != model.NameSourceUsuario {
		t.Errorf("late probe overwrote name: %q %s", c.Hostname, c.NameSource)
	}
	if c.Probe == nil || c.Probe.ServerState != model.ServerStatePQC || c.Verdict == model.VerdictIndeterminado {
		t.Errorf("late probe overwrote applied result: %+v", c)
	}
}

func firstConn(t *testing.T, st *store.Store) model.Connection {
	t.Helper()
	conns := st.Snapshot().Connections
	if len(conns) == 0 {
		t.Fatalf("no connections in snapshot")
	}
	return conns[0]
}
