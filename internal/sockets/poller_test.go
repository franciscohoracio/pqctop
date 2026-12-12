package sockets

import (
	"context"
	"net"
	"os"
	"testing"
	"time"

	"pqc-monitor/internal/model"
)

func TestIsIgnoredRemoteAddr(t *testing.T) {
	tests := []struct {
		ip          string
		wantIgnored bool
	}{
		{"127.0.0.1", true},
		{"127.0.1.1", true},
		{"::1", true},
		{"::ffff:127.0.0.1", true},
		{"169.254.10.20", true},
		{"fe80::1", true},
		{"224.0.0.251", true},
		{"ff02::1", true},
		{"0.0.0.0", true},
		{"::", true},
		{"invalid-ip", true},
		{"1.1.1.1", false},
		{"192.168.1.50", false},
		{"::ffff:1.1.1.1", false},
		{"2606:4700:4700::1111", false},
	}

	for _, tc := range tests {
		_, got := IsIgnoredRemoteAddr(tc.ip)
		if got != tc.wantIgnored {
			t.Errorf("IsIgnoredRemoteAddr(%q) = %v, want %v", tc.ip, got, tc.wantIgnored)
		}
	}
}

func TestPollerFiltersAndNoAccess(t *testing.T) {
	t0 := time.Date(2026, 12, 12, 10, 0, 0, 0, time.UTC)

	poller := NewPoller(
		WithInterval(5*time.Second),
		WithClock(func() time.Time { return t0 }),
		WithConnLister(func(ctx context.Context) ([]RawConnection, error) {
			return []RawConnection{
				{PID: 100, RemoteIP: "127.0.0.1", RemotePort: 8080, Status: "ESTABLISHED"},
				{PID: 100, RemoteIP: "::1", RemotePort: 8080, Status: "ESTABLISHED"},
				{PID: 100, RemoteIP: "169.254.1.1", RemotePort: 443, Status: "ESTABLISHED"},
				{PID: 100, RemoteIP: "224.0.0.1", RemotePort: 443, Status: "ESTABLISHED"},
				{PID: 100, RemoteIP: "1.1.1.1", RemotePort: 443, Status: "LISTEN"},
				{PID: 101, RemoteIP: "1.1.1.1", RemotePort: 443, Status: "ESTABLISHED"},
				{PID: 202, RemoteIP: "9.9.9.9", RemotePort: 443, Status: "ESTABLISHED"},
			}, nil
		}),
		WithProcInspector(func(ctx context.Context, pid int32) ProcessInfo {
			if pid == 101 {
				return ProcessInfo{Name: "chrome", Executable: "/usr/bin/chrome"}
			}
			// Simulate protected process that cannot be read.
			return ProcessInfo{NoAccess: true}
		}),
	)

	if poller.Interval() != 5*time.Second {
		t.Fatalf("Interval() = %v, want 5s", poller.Interval())
	}

	conns, err := poller.PollOnce(context.Background())
	if err != nil {
		t.Fatalf("PollOnce failed: %v", err)
	}
	if len(conns) != 2 {
		t.Fatalf("got %d connections, want 2: %+v", len(conns), conns)
	}

	var foundChrome, foundNoAccess bool
	for _, c := range conns {
		switch c.PID {
		case 101:
			foundChrome = true
			if c.AppName != "chrome" || c.Executable != "/usr/bin/chrome" || c.NoAccess {
				t.Errorf("unexpected chrome connection: %+v", c)
			}
		case 202:
			foundNoAccess = true
			if c.AppName != NoAccessLabel || !c.NoAccess {
				t.Errorf("expected 'sin acceso' for PID 202, got %+v", c)
			}
		}
	}
	if !foundChrome || !foundNoAccess {
		t.Fatalf("missing expected connections: foundChrome=%v foundNoAccess=%v", foundChrome, foundNoAccess)
	}
}

func TestPollerSessionHistoryAndDeduplication(t *testing.T) {
	t1 := time.Date(2026, 12, 12, 10, 0, 0, 0, time.UTC)
	t2 := t1.Add(4 * time.Second)
	t3 := t2.Add(4 * time.Second)

	now := t1
	pollNum := 0

	poller := NewPoller(
		WithClock(func() time.Time { return now }),
		WithConnLister(func(ctx context.Context) ([]RawConnection, error) {
			pollNum++
			switch pollNum {
			case 1:
				return []RawConnection{
					{PID: 500, RemoteIP: "1.1.1.1", RemotePort: 443, Status: "ESTABLISHED"},
					{PID: 600, RemoteIP: "8.8.8.8", RemotePort: 443, Status: "ESTABLISHED"},
				}, nil
			case 2:
				// PID 500 connection closed; PID 600 stays open.
				return []RawConnection{
					{PID: 600, RemoteIP: "8.8.8.8", RemotePort: 443, Status: "ESTABLISHED"},
				}, nil
			default:
				// Same app reconnects to 1.1.1.1:443 (even with a new PID 501): must deduplicate.
				return []RawConnection{
					{PID: 501, RemoteIP: "1.1.1.1", RemotePort: 443, Status: "ESTABLISHED"},
				}, nil
			}
		}),
		WithProcInspector(func(ctx context.Context, pid int32) ProcessInfo {
			if pid == 500 || pid == 501 {
				return ProcessInfo{Name: "curl", Executable: "/usr/bin/curl"}
			}
			return ProcessInfo{Name: "firefox", Executable: "/usr/bin/firefox"}
		}),
	)

	// Poll 1: both active.
	conns, err := poller.PollOnce(context.Background())
	if err != nil {
		t.Fatalf("poll 1 failed: %v", err)
	}
	if len(conns) != 2 {
		t.Fatalf("poll 1 len = %d, want 2", len(conns))
	}

	// Poll 2: curl connection disappears -> retained as inactive with original timestamps.
	now = t2
	conns, err = poller.PollOnce(context.Background())
	if err != nil {
		t.Fatalf("poll 2 failed: %v", err)
	}
	if len(conns) != 2 {
		t.Fatalf("poll 2 len = %d, want 2 (closed connection must stay in history)", len(conns))
	}
	for _, c := range conns {
		if c.AppName == "curl" {
			if c.Active {
				t.Errorf("curl should be inactive after poll 2")
			}
			if !c.FirstSeen.Equal(t1) || !c.LastSeen.Equal(t1) {
				t.Errorf("curl timestamps = (%v, %v), want (%v, %v)", c.FirstSeen, c.LastSeen, t1, t1)
			}
		}
		if c.AppName == "firefox" {
			if !c.Active {
				t.Errorf("firefox should be active after poll 2")
			}
			if !c.FirstSeen.Equal(t1) || !c.LastSeen.Equal(t2) {
				t.Errorf("firefox timestamps = (%v, %v), want (%v, %v)", c.FirstSeen, c.LastSeen, t1, t2)
			}
		}
	}

	// Poll 3: curl reconnects -> deduplicated, Active=true, FirstSeen=t1, LastSeen=t3.
	now = t3
	conns, err = poller.PollOnce(context.Background())
	if err != nil {
		t.Fatalf("poll 3 failed: %v", err)
	}
	if len(conns) != 2 {
		t.Fatalf("poll 3 len = %d, want 2 (reconnection must deduplicate)", len(conns))
	}
	for _, c := range conns {
		if c.AppName == "curl" {
			if !c.Active {
				t.Errorf("curl should be active again after poll 3")
			}
			if !c.FirstSeen.Equal(t1) || !c.LastSeen.Equal(t3) {
				t.Errorf("curl timestamps = (%v, %v), want (%v, %v)", c.FirstSeen, c.LastSeen, t1, t3)
			}
			if c.PID != 501 {
				t.Errorf("curl PID = %d, want 501", c.PID)
			}
		}
	}
}

func TestPollerLiveTCPDiscovery(t *testing.T) {
	// Find a non-loopback local unicast IP on this machine so the filter accepts it.
	localIP := findNonLoopbackIP()
	if localIP == "" {
		t.Skip("no non-loopback local IP available on this host")
	}

	ln, err := net.Listen("tcp", net.JoinHostPort(localIP, "0"))
	if err != nil {
		t.Skipf("cannot listen on %s: %v", localIP, err)
	}
	defer ln.Close()

	accepted := make(chan net.Conn, 1)
	go func() {
		c, err := ln.Accept()
		if err == nil {
			accepted <- c
		}
	}()

	client, err := net.DialTimeout("tcp", ln.Addr().String(), 2*time.Second)
	if err != nil {
		t.Skipf("cannot dial %s: %v", ln.Addr().String(), err)
	}
	defer client.Close()

	var serverConn net.Conn
	select {
	case serverConn = <-accepted:
		defer serverConn.Close()
	case <-time.After(2 * time.Second):
		t.Fatalf("timed out waiting for server accept")
	}

	targetPort := uint16(ln.Addr().(*net.TCPAddr).Port)
	selfPID := int32(os.Getpid())

	poller := NewPoller()
	conns, err := poller.PollOnce(context.Background())
	if err != nil {
		t.Fatalf("PollOnce with real gopsutil failed: %v", err)
	}

	found := false
	for _, c := range conns {
		if c.RemoteIP == localIP && c.RemotePort == targetPort && c.PID == selfPID {
			found = true
			if c.NoAccess || c.AppName == "" || c.AppName == NoAccessLabel {
				t.Errorf("expected readable own process name, got %+v", c)
			}
			break
		}
	}
	if !found {
		t.Errorf("did not observe live TCP connection to %s:%d for PID %d (saw %d conns)", localIP, targetPort, selfPID, len(conns))
	}
}

func findNonLoopbackIP() string {
	ifaces, err := net.Interfaces()
	if err != nil {
		return ""
	}
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			ipNet, ok := a.(*net.IPNet)
			if !ok || ipNet.IP == nil {
				continue
			}
			ip4 := ipNet.IP.To4()
			if ip4 == nil {
				continue
			}
			if norm, ignored := IsIgnoredRemoteAddr(ip4.String()); !ignored {
				return norm
			}
		}
	}
	return ""
}

func TestPollerRunSnapshotErrorsAndSorting(t *testing.T) {
	t0 := time.Date(2026, 12, 12, 10, 0, 0, 0, time.UTC)

	// PollOnce propagates ConnLister error.
	errPoller := NewPoller(WithConnLister(func(_ context.Context) ([]RawConnection, error) {
		return nil, context.DeadlineExceeded
	}))
	if _, err := errPoller.PollOnce(context.Background()); err != context.DeadlineExceeded {
		t.Fatalf("expected PollOnce to return lister error, got %v", err)
	}

	// Empty executable backfill, remote port 0 ignored, sorting tie-breakers, and Snapshot().
	pass := 0
	poller := NewPoller(
		WithInterval(15*time.Millisecond),
		WithClock(func() time.Time { return t0 }),
		WithConnLister(func(_ context.Context) ([]RawConnection, error) {
			pass++
			return []RawConnection{
				{PID: 10, RemoteIP: "1.1.1.1", RemotePort: 0, Status: "ESTABLISHED"}, // ignored port 0
				{PID: 10, RemoteIP: "2.2.2.2", RemotePort: 8443, Status: "ESTABLISHED"},
				{PID: 10, RemoteIP: "2.2.2.2", RemotePort: 443, Status: "ESTABLISHED"},
				{PID: 10, RemoteIP: "1.1.1.1", RemotePort: 443, Status: "ESTABLISHED"},
				{PID: 20, RemoteIP: "1.1.1.1", RemotePort: 443, Status: "ESTABLISHED"},
			}, nil
		}),
		WithProcInspector(func(_ context.Context, pid int32) ProcessInfo {
			if pid == 20 {
				// Empty Executable with NoAccess=false exercises AppName key fallback.
				return ProcessInfo{Name: "beta-app"}
			}
			if pass == 1 {
				return ProcessInfo{Name: "alpha-app"}
			}
			// Second pass supplies Executable for existing entry.
			return ProcessInfo{Name: "alpha-app", Executable: "/usr/bin/alpha"}
		}),
	)

	if _, err := poller.PollOnce(context.Background()); err != nil {
		t.Fatalf("PollOnce pass 1 failed: %v", err)
	}
	snap := poller.Snapshot()
	if len(snap) != 4 {
		t.Fatalf("Snapshot len = %d, want 4", len(snap))
	}
	// Tie-breaker order: alpha-app 1.1.1.1:443, alpha-app 2.2.2.2:443, alpha-app 2.2.2.2:8443, beta-app 1.1.1.1:443.
	if snap[0].AppName != "alpha-app" || snap[0].RemoteIP != "1.1.1.1" ||
		snap[1].RemoteIP != "2.2.2.2" || snap[1].RemotePort != 443 ||
		snap[2].RemotePort != 8443 || snap[3].AppName != "beta-app" {
		t.Errorf("unexpected Snapshot sort order: %+v", snap)
	}

	// Run polls immediately and then on ticker until context cancellation.
	ctx, cancel := context.WithCancel(context.Background())
	updates := 0
	done := make(chan struct{})
	go func() {
		poller.Run(ctx, func(_ []model.Connection, err error) {
			if err != nil {
				t.Errorf("Run callback got error: %v", err)
			}
			updates++
			if updates >= 2 {
				cancel()
			}
		})
		close(done)
	}()

	select {
	case <-done:
	case <-time.After(2 * time.Second):
		cancel()
		t.Fatalf("poller.Run did not stop after cancel")
	}
	if updates < 2 {
		t.Errorf("expected at least 2 Run updates, got %d", updates)
	}

	// defaultProcInspector edge cases (pid <= 0 and non-existent PID).
	if info := defaultProcInspector(context.Background(), 0); !info.NoAccess || info.Name != NoAccessLabel {
		t.Errorf("defaultProcInspector(0) = %+v, want NoAccess", info)
	}
	if info := defaultProcInspector(context.Background(), 999999999); !info.NoAccess || info.Name != NoAccessLabel {
		t.Errorf("defaultProcInspector(invalid) = %+v, want NoAccess", info)
	}
}

func TestPollerQUICDiscoveryAndTransportHistoryKey(t *testing.T) {
	t0 := time.Date(2026, 12, 12, 10, 0, 0, 0, time.UTC)

	poller := NewPoller(
		WithClock(func() time.Time { return t0 }),
		WithWindowsUDPMode(false),
		WithQUICPorts([]uint16{443, 8443}),
		WithConnLister(func(_ context.Context) ([]RawConnection, error) {
			return []RawConnection{
				// Chrome TCP + QUIC to same destination -> must produce 2 separate connections.
				{PID: 101, Transport: model.TransportTCP, LocalIP: "192.168.1.10", LocalPort: 50001, RemoteIP: "1.1.1.1", RemotePort: 443, Status: "ESTABLISHED"},
				{PID: 101, Transport: model.TransportQUIC, LocalIP: "192.168.1.10", LocalPort: 50002, RemoteIP: "1.1.1.1", RemotePort: 443},
				// Chrome QUIC IPv6.
				{PID: 101, Transport: model.TransportQUIC, LocalIP: "2001:db8::1", LocalPort: 50003, RemoteIP: "2607:f8b0::200a", RemotePort: 443},
				// Unconnected UDP listening socket (no remote) -> ignored.
				{PID: 101, Transport: model.TransportQUIC, LocalIP: "0.0.0.0", LocalPort: 5353, RemoteIP: "", RemotePort: 0},
				// QUIC to loopback -> ignored.
				{PID: 101, Transport: model.TransportQUIC, LocalIP: "127.0.0.1", LocalPort: 50004, RemoteIP: "127.0.0.1", RemotePort: 443},
				// UDP to non-QUIC port (DNS 53) -> ignored.
				{PID: 101, Transport: model.TransportQUIC, LocalIP: "192.168.1.10", LocalPort: 50005, RemoteIP: "8.8.8.8", RemotePort: 53},
			}, nil
		}),
		WithProcInspector(func(_ context.Context, _ int32) ProcessInfo {
			return ProcessInfo{Name: "Google Chrome", Executable: "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"}
		}),
	)

	conns, err := poller.PollOnce(context.Background())
	if err != nil {
		t.Fatalf("PollOnce failed: %v", err)
	}
	if len(conns) != 3 {
		t.Fatalf("got %d connections, want 3 (1 tcp + 2 quic): %+v", len(conns), conns)
	}

	var sawTCP, sawQUICv4, sawQUICv6 bool
	for _, c := range conns {
		if c.RemoteIP == "1.1.1.1" && c.Transport == model.TransportTCP && c.LocalPort == 50001 {
			sawTCP = true
		}
		if c.RemoteIP == "1.1.1.1" && c.Transport == model.TransportQUIC && c.LocalPort == 50002 {
			sawQUICv4 = true
		}
		if c.RemoteIP == "2607:f8b0::200a" && c.Transport == model.TransportQUIC && c.LocalPort == 50003 {
			sawQUICv6 = true
		}
	}
	if !sawTCP || !sawQUICv4 || !sawQUICv6 {
		t.Errorf("missing expected connections: tcp=%v quicv4=%v quicv6=%v", sawTCP, sawQUICv4, sawQUICv6)
	}
}

func TestPollerWindowsUDPIndexOnly(t *testing.T) {
	poller := NewPoller(
		WithWindowsUDPMode(true),
		WithConnLister(func(_ context.Context) ([]RawConnection, error) {
			return []RawConnection{
				{PID: 700, Transport: model.TransportQUIC, LocalIP: "0.0.0.0", LocalPort: 51000},
				{PID: 700, Transport: model.TransportTCP, LocalIP: "192.168.1.10", LocalPort: 51001, RemoteIP: "1.1.1.1", RemotePort: 443, Status: "ESTABLISHED"},
			}, nil
		}),
		WithProcInspector(func(_ context.Context, _ int32) ProcessInfo {
			return ProcessInfo{Name: "chrome.exe", Executable: `C:\Program Files\Google\Chrome\Application\chrome.exe`}
		}),
	)

	conns, err := poller.PollOnce(context.Background())
	if err != nil {
		t.Fatalf("PollOnce failed: %v", err)
	}
	// Only the TCP connection should appear in history; UDP must NOT create a connection on Windows.
	if len(conns) != 1 || conns[0].Transport != model.TransportTCP {
		t.Fatalf("expected only 1 TCP connection on Windows mode, got %+v", conns)
	}

	// Lookup for a captured QUIC flow using local port 51000 must resolve chrome.exe!
	m, ok := poller.Lookup(FlowKey{
		Transport:  model.TransportQUIC,
		LocalIP:    "192.168.1.10",
		LocalPort:  51000,
		RemoteIP:   "1.1.1.1",
		RemotePort: 443,
	})
	if !ok {
		t.Fatalf("expected Lookup to attribute Windows UDP port 51000")
	}
	if m.AppName != "chrome.exe" || m.PID != 700 || m.RemoteIP != "1.1.1.1" || m.RemotePort != 443 {
		t.Errorf("unexpected FlowMatch: %+v", m)
	}
}

func TestPollerLookupAndRequestPollRateLimit(t *testing.T) {
	now := time.Date(2026, 12, 12, 10, 0, 0, 0, time.UTC)
	listCalls := 0

	poller := NewPoller(
		WithClock(func() time.Time { return now }),
		WithWindowsUDPMode(false),
		WithConnLister(func(_ context.Context) ([]RawConnection, error) {
			listCalls++
			return []RawConnection{
				{
					PID:        42,
					Transport:  model.TransportTCP,
					LocalIP:    "192.168.1.10",
					LocalPort:  54321,
					RemoteIP:   "1.1.1.1",
					RemotePort: 443,
					Status:     "ESTABLISHED",
				},
			}, nil
		}),
		WithProcInspector(func(_ context.Context, _ int32) ProcessInfo {
			return ProcessInfo{Name: "curl", Executable: "/usr/bin/curl"}
		}),
	)

	// Burst of 10 immediate poll requests within the same second -> at most 1 PollOnce call.
	polledCount := 0
	for i := 0; i < 10; i++ {
		now = now.Add(50 * time.Millisecond)
		ok, _, err := poller.RequestPoll(context.Background())
		if err != nil {
			t.Fatalf("RequestPoll %d failed: %v", i, err)
		}
		if ok {
			polledCount++
		}
	}
	if polledCount != 1 || listCalls != 1 {
		t.Fatalf("burst of 10 RequestPoll within 1s: polledCount=%d listCalls=%d, want 1", polledCount, listCalls)
	}

	// Lookup exact 5-tuple succeeds.
	match, ok := poller.Lookup(FlowKey{
		Transport:  model.TransportTCP,
		LocalIP:    "192.168.1.10",
		LocalPort:  54321,
		RemoteIP:   "1.1.1.1",
		RemotePort: 443,
	})
	if !ok || match.AppName != "curl" || match.PID != 42 {
		t.Fatalf("Lookup exact flow = (%+v, %v), want curl PID 42", match, ok)
	}

	// After 1 second elapses, another immediate poll is permitted.
	now = now.Add(1 * time.Second)
	ok, _, err := poller.RequestPoll(context.Background())
	if err != nil || !ok || listCalls != 2 {
		t.Fatalf("RequestPoll after 1s = (%v, %v) listCalls=%d, want (true, nil) listCalls=2", ok, err, listCalls)
	}
}

