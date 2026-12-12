package main

import (
	"context"
	"errors"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"pqc-monitor/internal/capture"
	"pqc-monitor/internal/clientcap"
	"pqc-monitor/internal/model"
	"pqc-monitor/internal/names"
	"pqc-monitor/internal/probe"
	"pqc-monitor/internal/sockets"
	"pqc-monitor/internal/store"
)

type fakeLookupBackend struct {
	ptr map[string][]string
	fwd map[string][]net.IPAddr
}

func (f fakeLookupBackend) LookupAddr(_ context.Context, addr string) ([]string, error) {
	return f.ptr[addr], nil
}

func (f fakeLookupBackend) LookupIPAddr(_ context.Context, host string) ([]net.IPAddr, error) {
	return f.fwd[host], nil
}

func TestProtocolForPort(t *testing.T) {
	if got := protocolForPort(22); got != "ssh" {
		t.Errorf("protocolForPort(22) = %q, want ssh", got)
	}
	for _, p := range []uint16{443, 8443, 80, 993} {
		if got := protocolForPort(p); got != "tls" {
			t.Errorf("protocolForPort(%d) = %q, want tls", p, got)
		}
	}
}

func TestCoordinatorInFlightTracking(t *testing.T) {
	c := newCoordinator(nil, nil, nil, nil, nil)
	dk := destKey{ip: "1.1.1.1", port: 443}

	if !c.markInFlight(dk) {
		t.Fatalf("first markInFlight should succeed")
	}
	if c.markInFlight(dk) {
		t.Fatalf("duplicate markInFlight should return false")
	}
	c.clearInFlight(dk)
	if !c.markInFlight(dk) {
		t.Fatalf("markInFlight after clearInFlight should succeed")
	}
}

func TestCoordinatorPollAndEnrichOnceSuccessAndDeduplication(t *testing.T) {
	now := time.Date(2026, 12, 12, 10, 0, 0, 0, time.UTC)

	poller := sockets.NewPoller(
		sockets.WithClock(func() time.Time { return now }),
		sockets.WithConnLister(func(_ context.Context) ([]sockets.RawConnection, error) {
			return []sockets.RawConnection{
				{PID: 101, RemoteIP: "1.1.1.1", RemotePort: 443, Status: "ESTABLISHED"},
				{PID: 102, RemoteIP: "1.1.1.1", RemotePort: 443, Status: "ESTABLISHED"},
				{PID: 201, RemoteIP: "203.0.113.10", RemotePort: 22, Status: "ESTABLISHED"},
			}, nil
		}),
		sockets.WithProcInspector(func(_ context.Context, pid int32) sockets.ProcessInfo {
			if pid == 201 {
				return sockets.ProcessInfo{Name: "ssh", Executable: "/usr/bin/ssh"}
			}
			return sockets.ProcessInfo{Name: "chrome", Executable: "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"}
		}),
	)

	resolver := names.NewResolver(
		names.WithDNSCacheReader(func() map[string]string {
			return map[string]string{"1.1.1.1": "one.one.one.one"}
		}),
		names.WithLookupBackend(fakeLookupBackend{
			ptr: map[string][]string{"203.0.113.10": {"ssh.example.test."}},
			fwd: map[string][]net.IPAddr{"ssh.example.test": {{IP: net.ParseIP("203.0.113.10")}}},
		}),
	)

	var tlsCalls atomic.Int32
	var sshCalls atomic.Int32
	sched := probe.NewScheduler(probe.SchedulerConfig{
		TLSProbe: func(_ context.Context, host string, port uint16, sni string) model.ProbeResult {
			tlsCalls.Add(1)
			return model.ProbeResult{
				Host:           host,
				Port:           port,
				Protocol:       "tls",
				SNI:            sni,
				TLSVersion:     model.TLSVersion13,
				TLSVersionName: "TLS 1.3",
				CurveID:        model.CurveX25519MLKEM768,
				CurveName:      "X25519MLKEM768",
			}
		},
		SSHProbe: func(_ context.Context, host string, port uint16) model.ProbeResult {
			sshCalls.Add(1)
			return model.ProbeResult{
				Host:                 host,
				Port:                 port,
				Protocol:             "ssh",
				SSHBanner:            "SSH-2.0-OpenSSH_9.9",
				SSHKEXAlgorithms:     []string{"mlkem768x25519-sha256"},
				SSHHostKeyAlgorithms: []string{"ssh-ed25519"},
			}
		},
	})

	detector := clientcap.NewDetector(
		clientcap.WithGOOS("darwin"),
		clientcap.WithOSVersionDetector(func(exePath string) (string, string, bool) {
			return "132.0.0.0", "Google Chrome", true
		}),
		clientcap.WithOpenSSHDetector(func(_ context.Context, exePath string) (string, bool) {
			return "9.9p1", true
		}),
	)

	st := store.New(store.WithClock(func() time.Time { return now }))
	defer st.Close()

	coord := newCoordinator(poller, resolver, sched, detector, st)
	if err := coord.pollAndEnrichOnce(context.Background()); err != nil {
		t.Fatalf("pollAndEnrichOnce failed: %v", err)
	}

	if tlsCalls.Load() != 1 {
		t.Errorf("expected 1 deduplicated TLS probe call, got %d", tlsCalls.Load())
	}
	if sshCalls.Load() != 1 {
		t.Errorf("expected 1 SSH probe call, got %d", sshCalls.Load())
	}

	snap := st.Snapshot()
	if len(snap.Connections) != 2 {
		t.Fatalf("expected 2 connections in snapshot, got %d", len(snap.Connections))
	}

	byPort := map[uint16]model.Connection{}
	for _, c := range snap.Connections {
		byPort[c.RemotePort] = c
	}

	tlsConn := byPort[443]
	if tlsConn.Hostname != "one.one.one.one" {
		t.Errorf("TLS Hostname = %q, want one.one.one.one", tlsConn.Hostname)
	}
	if tlsConn.Verdict != model.VerdictProtegida {
		t.Errorf("TLS Verdict = %q, want protegida", tlsConn.Verdict)
	}

	sshConn := byPort[22]
	if sshConn.Hostname != "ssh.example.test" {
		t.Errorf("SSH Hostname = %q, want ssh.example.test", sshConn.Hostname)
	}
	if sshConn.Verdict != model.VerdictProtegida {
		t.Errorf("SSH Verdict = %q, want protegida", sshConn.Verdict)
	}
}

func TestCoordinatorPollAndEnrichOncePollerError(t *testing.T) {
	wantErr := errors.New("socket read failed")
	poller := sockets.NewPoller(sockets.WithConnLister(func(_ context.Context) ([]sockets.RawConnection, error) {
		return nil, wantErr
	}))
	st := store.New()
	defer st.Close()

	coord := newCoordinator(poller, names.NewResolver(), probe.NewScheduler(probe.SchedulerConfig{}), clientcap.NewDetector(), st)
	if err := coord.pollAndEnrichOnce(context.Background()); !errors.Is(err, wantErr) {
		t.Fatalf("expected error %v, got %v", wantErr, err)
	}
}

func TestCoordinatorPollAndEnrichOnceSkipsInFlightAndRespectsCancel(t *testing.T) {
	poller := sockets.NewPoller(
		sockets.WithConnLister(func(_ context.Context) ([]sockets.RawConnection, error) {
			return []sockets.RawConnection{
				{PID: 1, RemoteIP: "198.51.100.5", RemotePort: 443, Status: "ESTABLISHED"},
			}, nil
		}),
		sockets.WithProcInspector(func(_ context.Context, _ int32) sockets.ProcessInfo {
			return sockets.ProcessInfo{Name: "app", Executable: "/bin/app"}
		}),
	)

	var probeCalled atomic.Int32
	sched := probe.NewScheduler(probe.SchedulerConfig{
		TLSProbe: func(_ context.Context, host string, port uint16, _ string) model.ProbeResult {
			probeCalled.Add(1)
			return model.ProbeResult{Host: host, Port: port, Protocol: "tls"}
		},
	})
	resolver := names.NewResolver(
		names.WithDNSCacheReader(func() map[string]string { return nil }),
		names.WithLookupBackend(fakeLookupBackend{}),
	)
	detector := clientcap.NewDetector(
		clientcap.WithOSVersionDetector(func(string) (string, string, bool) { return "", "", false }),
		clientcap.WithGoDetector(func(string) (model.ClientCapability, bool) { return model.ClientCapability{}, false }),
	)
	st := store.New()
	defer st.Close()

	coord := newCoordinator(poller, resolver, sched, detector, st)
	// Pre-mark destination as in-flight so pollAndEnrichOnce skips probing it.
	coord.markInFlight(destKey{ip: "198.51.100.5", port: 443, transport: model.TransportTCP})
	defer coord.clearInFlight(destKey{ip: "198.51.100.5", port: 443, transport: model.TransportTCP})

	if err := coord.pollAndEnrichOnce(context.Background()); err != nil {
		t.Fatalf("pollAndEnrichOnce failed: %v", err)
	}
	if probeCalled.Load() != 0 {
		t.Errorf("expected probe to be skipped while destination is in-flight, got %d calls", probeCalled.Load())
	}

	// Already-canceled context returns promptly without hanging.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := coord.pollAndEnrichOnce(ctx); err != nil {
		t.Fatalf("pollAndEnrichOnce with canceled ctx failed: %v", err)
	}
}

func TestCoordinatorRunBackground(t *testing.T) {
	var polls atomic.Int32
	var wg sync.WaitGroup
	wg.Add(2)

	poller := sockets.NewPoller(
		sockets.WithInterval(20*time.Millisecond),
		sockets.WithConnLister(func(_ context.Context) ([]sockets.RawConnection, error) {
			if n := polls.Add(1); n <= 2 {
				wg.Done()
			}
			return nil, nil
		}),
	)
	resolver := names.NewResolver(names.WithDNSCacheReader(func() map[string]string { return nil }))
	sched := probe.NewScheduler(probe.SchedulerConfig{})
	detector := clientcap.NewDetector()
	st := store.New()
	defer st.Close()

	coord := newCoordinator(poller, resolver, sched, detector, st)
	ctx, cancel := context.WithCancel(context.Background())

	done := make(chan struct{})
	go func() {
		coord.runBackground(ctx)
		close(done)
	}()

	waitCh := make(chan struct{})
	go func() {
		wg.Wait()
		close(waitCh)
	}()

	select {
	case <-waitCh:
	case <-time.After(2 * time.Second):
		cancel()
		t.Fatalf("timed out waiting for background polls (got %d)", polls.Load())
	}

	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatalf("runBackground did not exit after cancel")
	}
}

func TestCoordinatorObservationAttributionPendingWindowsQUICAndDowngrade(t *testing.T) {
	now := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
	var mu sync.Mutex
	curTime := func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return now
	}
	advance := func(d time.Duration) {
		mu.Lock()
		now = now.Add(d)
		mu.Unlock()
	}

	// Windows-mode UDP poller: UDP port 51000 owned by chrome.exe without remote address.
	poller := sockets.NewPoller(
		sockets.WithClock(curTime),
		sockets.WithWindowsUDPMode(true),
		sockets.WithConnLister(func(_ context.Context) ([]sockets.RawConnection, error) {
			return []sockets.RawConnection{
				{PID: 700, Transport: model.TransportQUIC, LocalIP: "0.0.0.0", LocalPort: 51000},
				{PID: 800, Transport: model.TransportTCP, LocalIP: "192.168.1.10", LocalPort: 52000, RemoteIP: "198.51.100.50", RemotePort: 443, Status: "ESTABLISHED"},
			}, nil
		}),
		sockets.WithProcInspector(func(_ context.Context, pid int32) sockets.ProcessInfo {
			if pid == 700 {
				return sockets.ProcessInfo{Name: "chrome.exe", Executable: `C:\Chrome\chrome.exe`}
			}
			return sockets.ProcessInfo{Name: "curl", Executable: "/usr/bin/curl"}
		}),
	)
	if _, err := poller.PollOnce(context.Background()); err != nil {
		t.Fatal(err)
	}

	// Confirmation probe for downgrade: blocks on gate so we can inspect intermediate sin-pqc-proveedor
	// before it resolves to pqc -> posible-downgrade!
	probeGate := make(chan struct{})
	probeDone := make(chan struct{}, 4)
	var probedSNI atomic.Value
	sched := probe.NewScheduler(probe.SchedulerConfig{
		TLSProbe: func(_ context.Context, host string, port uint16, sni string) model.ProbeResult {
			probedSNI.Store(sni)
			<-probeGate
			defer func() { probeDone <- struct{}{} }()
			return model.ProbeResult{
				Host:           host,
				Port:           port,
				Transport:      model.TransportTCP,
				Protocol:       "tls",
				SNI:            sni,
				TLSVersion:     model.TLSVersion13,
				TLSVersionName: "TLS 1.3",
				CurveID:        model.CurveX25519MLKEM768,
				CurveName:      "X25519MLKEM768",
				ServerState:    model.ServerStatePQC,
			}
		},
		QUICProbe: func(_ context.Context, host string, port uint16, sni string) model.ProbeResult {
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

	st := store.New(store.WithClock(curTime))
	defer st.Close()

	coord := newCoordinator(poller, names.NewResolver(), sched, nil, st)
	coord.now = curTime

	// 1. Windows QUIC observation from local port 51000 -> creates QUIC connection for chrome.exe.
	coord.handleObservation(context.Background(), capture.CapturedObservation{
		Flow: sockets.FlowKey{
			Transport:  model.TransportQUIC,
			LocalIP:    "192.168.1.10",
			LocalPort:  51000,
			RemoteIP:   "1.1.1.1",
			RemotePort: 443,
		},
		Observation: model.Observation{
			Transport:        model.TransportQUIC,
			Protocol:         "tls",
			TLSVersion:       model.TLSVersion13,
			ClientOfferedPQC: true,
			SelectedGroupID:  model.CurveX25519MLKEM768,
			SelectedGroup:    "X25519MLKEM768",
			SNI:              "cloudflare.com",
			ObservedAt:       curTime(),
		},
	})
	qConn, ok := st.GetConnection(store.ConnKey{App: `C:\Chrome\chrome.exe`, RemoteIP: "1.1.1.1", RemotePort: 443, Transport: model.TransportQUIC})
	if !ok {
		t.Fatalf("expected Windows QUIC connection to be created from capture flow")
	}
	if qConn.Verdict != model.VerdictProtegida || qConn.Evidence != model.EvidenceObservada || qConn.Hostname != "cloudflare.com" {
		t.Errorf("Windows QUIC conn = %+v, want protegida/observada/cloudflare.com", qConn)
	}

	// 2. Downgrade confirmation (D7): client offered PQC, negotiated X25519 -> starts as sin-pqc-proveedor,
	// transitions to posible-downgrade when confirmation probe returns PQC for same IP + observed SNI.
	coord.handleObservation(context.Background(), capture.CapturedObservation{
		Flow: sockets.FlowKey{
			Transport:  model.TransportTCP,
			LocalIP:    "192.168.1.10",
			LocalPort:  52000,
			RemoteIP:   "198.51.100.50",
			RemotePort: 443,
		},
		Observation: model.Observation{
			Transport:        model.TransportTCP,
			Protocol:         "tls",
			TLSVersion:       model.TLSVersion13,
			ClientOfferedPQC: true,
			SelectedGroupID:  0x001d,
			SelectedGroup:    "X25519",
			SNI:              "bank.example.com",
			ObservedAt:       curTime(),
		},
	})

	dKey := store.ConnKey{App: "/usr/bin/curl", RemoteIP: "198.51.100.50", RemotePort: 443, Transport: model.TransportTCP}
	beforeConfirm, ok := st.GetConnection(dKey)
	if !ok {
		t.Fatalf("missing downgrade test connection")
	}
	if beforeConfirm.Verdict != model.VerdictSinPQCProveedor || beforeConfirm.Evidence != model.EvidenceObservada {
		t.Errorf("before confirmation probe: verdict=%q evidence=%q, want sin-pqc-proveedor/observada", beforeConfirm.Verdict, beforeConfirm.Evidence)
	}

	// Release confirmation probe -> must transition to posible-downgrade!
	close(probeGate)
	select {
	case <-probeDone:
	case <-time.After(2 * time.Second):
		t.Fatalf("timed out waiting for downgrade confirmation probe")
	}
	// Wait briefly for store update goroutine to finish SetProbeResultForConn.
	deadline := time.Now().Add(1 * time.Second)
	for time.Now().Before(deadline) {
		afterConfirm, _ := st.GetConnection(dKey)
		if afterConfirm.Verdict == model.VerdictPosibleDowngrade {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	afterConfirm, _ := st.GetConnection(dKey)
	if afterConfirm.Verdict != model.VerdictPosibleDowngrade || afterConfirm.Evidence != model.EvidenceObservada {
		t.Errorf("after confirmation probe: verdict=%q evidence=%q, want posible-downgrade/observada", afterConfirm.Verdict, afterConfirm.Evidence)
	}
	if gotSNI, _ := probedSNI.Load().(string); gotSNI != "bank.example.com" {
		t.Errorf("confirmation probe SNI = %q, want bank.example.com", gotSNI)
	}

	// 3. Unattributed flow stays pending for 30s, then appears under app "sin atribuir".
	coord.handleObservation(context.Background(), capture.CapturedObservation{
		Flow: sockets.FlowKey{
			Transport:  model.TransportTCP,
			LocalIP:    "192.168.1.10",
			LocalPort:  59999,
			RemoteIP:   "203.0.113.99",
			RemotePort: 443,
		},
		Observation: model.Observation{
			Transport:        model.TransportTCP,
			Protocol:         "tls",
			TLSVersion:       model.TLSVersion13,
			ClientOfferedPQC: true,
			SelectedGroupID:  model.CurveX25519MLKEM768,
			SelectedGroup:    "X25519MLKEM768",
			ObservedAt:       curTime(),
		},
	})
	coord.flushPendingObservations(context.Background())
	if _, exists := st.GetConnection(store.ConnKey{App: store.UnattributedAppLabel, RemoteIP: "203.0.113.99", RemotePort: 443, Transport: model.TransportTCP}); exists {
		t.Fatalf("unattributed observation should not appear before 30s")
	}

	advance(31 * time.Second)
	coord.flushPendingObservations(context.Background())
	unattrib, exists := st.GetConnection(store.ConnKey{App: store.UnattributedAppLabel, RemoteIP: "203.0.113.99", RemotePort: 443, Transport: model.TransportTCP})
	if !exists || unattrib.AppName != store.UnattributedAppLabel || unattrib.Verdict != model.VerdictProtegida {
		t.Fatalf("expected unattributed connection after 30s, got (%+v, %v)", unattrib, exists)
	}
}

