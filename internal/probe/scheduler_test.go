package probe

import (
	"context"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"pqc-monitor/internal/model"
)

func TestSchedulerCacheReuseAndTTL(t *testing.T) {
	now := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
	var tlsCalls int32
	var shouldFail atomic.Bool

	sched := NewScheduler(SchedulerConfig{
		Clock: func() time.Time { return now },
		TLSProbe: func(ctx context.Context, host string, port uint16, sni string) model.ProbeResult {
			atomic.AddInt32(&tlsCalls, 1)
			if shouldFail.Load() {
				return model.ProbeResult{
					Host:        host,
					Port:        port,
					Protocol:    "tls",
					Error:       "error: timeout",
					ServerState: model.ServerStateDesconocido,
					Reason:      "error: timeout",
				}
			}
			return model.ProbeResult{
				Host:        host,
				Port:        port,
				Protocol:    "tls",
				SNI:         sni,
				ServerState: model.ServerStatePQC,
				CurveID:     model.CurveX25519MLKEM768,
			}
		},
	})

	// First call probes.
	res1 := sched.Probe(context.Background(), "1.1.1.1", 443, "cloudflare.com")
	if res1.ServerState != model.ServerStatePQC || atomic.LoadInt32(&tlsCalls) != 1 {
		t.Fatalf("first probe unexpected: state=%q calls=%d", res1.ServerState, tlsCalls)
	}

	// 10 minutes later: reused from cache (TTL = 30 min).
	now = now.Add(10 * time.Minute)
	res2 := sched.Probe(context.Background(), "1.1.1.1", 443, "cloudflare.com")
	if res2.ServerState != model.ServerStatePQC || atomic.LoadInt32(&tlsCalls) != 1 {
		t.Fatalf("expected cache hit at 10m, got calls=%d", tlsCalls)
	}

	// ProbeManual ignores cache.
	_ = sched.ProbeManual(context.Background(), "cloudflare.com", 443)
	if atomic.LoadInt32(&tlsCalls) != 2 {
		t.Fatalf("expected ProbeManual to bypass cache, calls=%d", tlsCalls)
	}

	// After 31 minutes total: cache expires, re-probes and fails -> 5 min error TTL.
	now = now.Add(21 * time.Minute)
	shouldFail.Store(true)
	res3 := sched.Probe(context.Background(), "1.1.1.1", 443, "cloudflare.com")
	if res3.ServerState != model.ServerStateDesconocido || atomic.LoadInt32(&tlsCalls) != 3 {
		t.Fatalf("expected re-probe after 30m TTL, state=%q calls=%d", res3.ServerState, tlsCalls)
	}

	// 3 minutes later: error cached.
	now = now.Add(3 * time.Minute)
	_ = sched.Probe(context.Background(), "1.1.1.1", 443, "cloudflare.com")
	if atomic.LoadInt32(&tlsCalls) != 3 {
		t.Fatalf("expected error cache hit at 3m, calls=%d", tlsCalls)
	}

	// 3 more minutes later (6m total): error cache expired -> re-probes.
	now = now.Add(3 * time.Minute)
	shouldFail.Store(false)
	res4 := sched.Probe(context.Background(), "1.1.1.1", 443, "cloudflare.com")
	if res4.ServerState != model.ServerStatePQC || atomic.LoadInt32(&tlsCalls) != 4 {
		t.Fatalf("expected re-probe after 5m error TTL, state=%q calls=%d", res4.ServerState, tlsCalls)
	}
}

func TestSchedulerConcurrencyLimit(t *testing.T) {
	var inFlight int32
	var maxSeen int32

	sched := NewScheduler(SchedulerConfig{
		MaxConcurrency: 8,
		TLSProbe: func(ctx context.Context, host string, port uint16, sni string) model.ProbeResult {
			cur := atomic.AddInt32(&inFlight, 1)
			for {
				prev := atomic.LoadInt32(&maxSeen)
				if cur <= prev || atomic.CompareAndSwapInt32(&maxSeen, prev, cur) {
					break
				}
			}
			time.Sleep(30 * time.Millisecond)
			atomic.AddInt32(&inFlight, -1)
			return model.ProbeResult{Host: host, Port: port, Protocol: "tls", ServerState: model.ServerStatePQC}
		},
	})

	var wg sync.WaitGroup
	for i := 0; i < 24; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			ip := fmt.Sprintf("198.51.100.%d", idx+1)
			sched.Probe(context.Background(), ip, 443, "")
		}(i)
	}
	wg.Wait()

	if maxSeen > 8 {
		t.Fatalf("max concurrent probes = %d, exceeded limit 8", maxSeen)
	}
	if maxSeen == 0 {
		t.Fatalf("expected probes to execute")
	}
}

func TestSchedulerPortsAndExclusions(t *testing.T) {
	var probeCalls int32
	ex, err := ParseExclusions("203.0.113.0/24, internal.corp")
	if err != nil {
		t.Fatalf("ParseExclusions failed: %v", err)
	}

	sched := NewScheduler(SchedulerConfig{
		NoPrivate:  true,
		NoSSH:      true,
		Exclusions: ex,
		TLSProbe: func(ctx context.Context, host string, port uint16, sni string) model.ProbeResult {
			atomic.AddInt32(&probeCalls, 1)
			return model.ProbeResult{Host: host, Port: port, Protocol: "tls", ServerState: model.ServerStatePQC}
		},
		SSHProbe: func(ctx context.Context, host string, port uint16) model.ProbeResult {
			atomic.AddInt32(&probeCalls, 1)
			return model.ProbeResult{Host: host, Port: port, Protocol: "ssh", ServerState: model.ServerStatePQC}
		},
	})

	// Unlisted port -> no-auditado.
	r := sched.Probe(context.Background(), "1.1.1.1", 9000, "")
	if r.ServerState != model.ServerStateNoAuditado {
		t.Errorf("port 9000 state = %q, want %q", r.ServerState, model.ServerStateNoAuditado)
	}

	// Plaintext port -> texto-claro without probing.
	r = sched.Probe(context.Background(), "1.1.1.1", 80, "example.com")
	if r.ServerState != model.ServerStateTextoClaro {
		t.Errorf("port 80 state = %q, want %q", r.ServerState, model.ServerStateTextoClaro)
	}

	// Private IP -> excluido (spec scenario: 192.168.1.50:22).
	r = sched.Probe(context.Background(), "192.168.1.50", 22, "")
	if r.ServerState != model.ServerStateExcluido {
		t.Errorf("private IP state = %q, want %q", r.ServerState, model.ServerStateExcluido)
	}

	// Public SSH with --no-ssh -> excluido.
	r = sched.Probe(context.Background(), "198.51.100.10", 22, "")
	if r.ServerState != model.ServerStateExcluido {
		t.Errorf("--no-ssh state = %q, want %q", r.ServerState, model.ServerStateExcluido)
	}

	// Excluded CIDR -> excluido.
	r = sched.Probe(context.Background(), "203.0.113.42", 443, "")
	if r.ServerState != model.ServerStateExcluido {
		t.Errorf("excluded CIDR state = %q, want %q", r.ServerState, model.ServerStateExcluido)
	}

	// Excluded hostname subdomain -> excluido.
	r = sched.Probe(context.Background(), "198.51.100.20", 443, "api.internal.corp")
	if r.ServerState != model.ServerStateExcluido {
		t.Errorf("excluded host state = %q, want %q", r.ServerState, model.ServerStateExcluido)
	}

	if atomic.LoadInt32(&probeCalls) != 0 {
		t.Fatalf("expected 0 probe calls for excluded/plaintext/unlisted targets, got %d", probeCalls)
	}

	// Invalid CIDR must return error.
	if _, err := ParseExclusions("10.0.0.0/99"); err == nil {
		t.Errorf("expected error for invalid CIDR 10.0.0.0/99")
	}
}

func TestParseHostPort(t *testing.T) {
	tests := []struct {
		raw      string
		wantHost string
		wantPort uint16
		wantErr  bool
	}{
		{"cloudflare.com", "cloudflare.com", 443, false},
		{"  cloudflare.com:8443  ", "cloudflare.com", 8443, false},
		{"1.1.1.1:22", "1.1.1.1", 22, false},
		{"2606:4700:4700::1111", "2606:4700:4700::1111", 443, false},
		{"[::1]", "::1", 443, false},
		{"[::1]:8443", "::1", 8443, false},
		{"", "", 0, true},
		{"   ", "", 0, true},
		{":443", "", 0, true},
		{"example.com:0", "", 0, true},
		{"example.com:70000", "", 0, true},
		{"example.com:abc", "", 0, true},
	}

	for _, tc := range tests {
		h, p, err := ParseHostPort(tc.raw)
		if tc.wantErr {
			if err == nil {
				t.Errorf("ParseHostPort(%q) expected error, got (%q, %d)", tc.raw, h, p)
			}
			continue
		}
		if err != nil {
			t.Errorf("ParseHostPort(%q) unexpected error: %v", tc.raw, err)
			continue
		}
		if h != tc.wantHost || p != tc.wantPort {
			t.Errorf("ParseHostPort(%q) = (%q, %d), want (%q, %d)", tc.raw, h, p, tc.wantHost, tc.wantPort)
		}
	}
}

func TestIsPrivateIPAndExclusionsEdgeCases(t *testing.T) {
	for ip, want := range map[string]bool{
		"10.1.2.3":         true,
		"172.16.0.1":       true,
		"192.168.1.1":      true,
		"fd12:3456:789a::": true,
		"::ffff:10.0.0.1":  true,
		"1.1.1.1":          false,
		"2606:4700::1":     false,
		"not-an-ip":        false,
	} {
		if got := IsPrivateIP(ip); got != want {
			t.Errorf("IsPrivateIP(%q) = %v, want %v", ip, got, want)
		}
	}

	// Nil Exclusions never matches.
	var nilEx *Exclusions
	if nilEx.Match("1.1.1.1", "example.com") {
		t.Errorf("nil Exclusions should not match")
	}

	// Single IP, empty tokens, exact hostname.
	ex, err := ParseExclusions(" , 198.51.100.7 , example.org. , ")
	if err != nil {
		t.Fatalf("ParseExclusions failed: %v", err)
	}
	if !ex.Match("198.51.100.7", "") {
		t.Errorf("expected single IP exclusion to match")
	}
	if !ex.Match("", "EXAMPLE.ORG.") {
		t.Errorf("expected exact hostname exclusion to match case-insensitively")
	}
	if ex.Match("198.51.100.8", "other.org") {
		t.Errorf("unexpected exclusion match")
	}
}

func TestSchedulerSSHManualAndCanceledSemaphore(t *testing.T) {
	var sshCalls, tlsCalls atomic.Int32
	blockCh := make(chan struct{})
	startedCh := make(chan struct{}, 1)

	sched := NewScheduler(SchedulerConfig{
		MaxConcurrency: 1,
		TLSProbe: func(_ context.Context, host string, port uint16, sni string) model.ProbeResult {
			tlsCalls.Add(1)
			select {
			case startedCh <- struct{}{}:
			default:
			}
			<-blockCh
			return model.ProbeResult{Host: host, Port: port, Protocol: "tls", ServerState: model.ServerStatePQC}
		},
		SSHProbe: func(_ context.Context, host string, port uint16) model.ProbeResult {
			sshCalls.Add(1)
			return model.ProbeResult{Host: host, Port: port, Protocol: "ssh", ServerState: model.ServerStatePQC}
		},
	})

	// ProbeManual with port 0 defaults to 443; ProbeManual on SSH port 22 invokes SSHProbe.
	resSSH := sched.ProbeManual(context.Background(), "git.example.test", 22)
	if resSSH.Protocol != "ssh" || sshCalls.Load() != 1 {
		t.Errorf("ProbeManual SSH unexpected: %+v calls=%d", resSSH, sshCalls.Load())
	}

	// Regular Probe on port 22 uses SSHProbe.
	resSSH2 := sched.Probe(context.Background(), "198.51.100.9", 22, "git.example.test")
	if resSSH2.Protocol != "ssh" || sshCalls.Load() != 2 {
		t.Errorf("Probe SSH unexpected: %+v calls=%d", resSSH2, sshCalls.Load())
	}

	// Saturate the single semaphore slot, then call Probe with an already-canceled context.
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		_ = sched.Probe(context.Background(), "198.51.100.1", 443, "")
	}()
	<-startedCh

	canceledCtx, cancel := context.WithCancel(context.Background())
	cancel()
	resCanceled := sched.Probe(canceledCtx, "198.51.100.2", 443, "")
	if resCanceled.Error == "" || resCanceled.ServerState != model.ServerStateDesconocido {
		t.Errorf("expected error when canceled waiting for semaphore, got %+v", resCanceled)
	}

	// Second waiter on same key hits post-semaphore cache check once slot releases.
	waiterDone := make(chan model.ProbeResult, 1)
	go func() {
		waiterDone <- sched.Probe(context.Background(), "198.51.100.1", 443, "")
	}()
	time.Sleep(20 * time.Millisecond)
	close(blockCh)
	wg.Wait()

	resCached := <-waiterDone
	if resCached.ServerState != model.ServerStatePQC || tlsCalls.Load() != 1 {
		t.Errorf("expected post-semaphore cache reuse (1 TLS call), got calls=%d res=%+v", tlsCalls.Load(), resCached)
	}

	// ProbeManual with port 0 defaults to 443.
	resDefaultPort := sched.ProbeManual(context.Background(), "example.com", 0)
	if resDefaultPort.Port != 443 {
		t.Errorf("ProbeManual(port=0) got port %d, want 443", resDefaultPort.Port)
	}
}

func TestSchedulerQUICSelectionSeparateCacheAndManual(t *testing.T) {
	var tlsCalls, quicCalls atomic.Int32

	sched := NewScheduler(SchedulerConfig{
		QUICPorts: []uint16{443, 8443},
		TLSProbe: func(_ context.Context, host string, port uint16, sni string) model.ProbeResult {
			tlsCalls.Add(1)
			return model.ProbeResult{
				Host:        host,
				Port:        port,
				Transport:   model.TransportTCP,
				Protocol:    "tls",
				SNI:         sni,
				ServerState: model.ServerStateClasico,
				CurveName:   "X25519",
			}
		},
		QUICProbe: func(_ context.Context, host string, port uint16, sni string) model.ProbeResult {
			quicCalls.Add(1)
			return model.ProbeResult{
				Host:        host,
				Port:        port,
				Transport:   model.TransportQUIC,
				Protocol:    "tls",
				SNI:         sni,
				ServerState: model.ServerStatePQC,
				CurveName:   "X25519MLKEM768",
			}
		},
	})

	// Same host:port over TCP and QUIC must invoke separate probes and cache independently.
	rTCP := sched.ProbeWithTransport(context.Background(), "1.1.1.1", 443, "example.com", model.TransportTCP)
	rQUIC := sched.ProbeWithTransport(context.Background(), "1.1.1.1", 443, "example.com", model.TransportQUIC)
	if rTCP.ServerState != model.ServerStateClasico || rTCP.Transport != model.TransportTCP {
		t.Errorf("TCP probe = %+v, want clasico/tcp", rTCP)
	}
	if rQUIC.ServerState != model.ServerStatePQC || rQUIC.Transport != model.TransportQUIC {
		t.Errorf("QUIC probe = %+v, want pqc/quic", rQUIC)
	}
	if tlsCalls.Load() != 1 || quicCalls.Load() != 1 {
		t.Fatalf("calls = (tls=%d, quic=%d), want (1, 1)", tlsCalls.Load(), quicCalls.Load())
	}

	// Second QUIC call hits QUIC cache.
	_ = sched.ProbeWithTransport(context.Background(), "1.1.1.1", 443, "example.com", model.TransportQUIC)
	if quicCalls.Load() != 1 {
		t.Fatalf("expected QUIC cache hit, got %d calls", quicCalls.Load())
	}

	// Unlisted QUIC port -> no-auditado.
	rUnlisted := sched.ProbeWithTransport(context.Background(), "1.1.1.1", 9000, "example.com", model.TransportQUIC)
	if rUnlisted.ServerState != model.ServerStateNoAuditado {
		t.Errorf("unlisted QUIC port state = %q, want no-auditado", rUnlisted.ServerState)
	}

	// ProbeManualWithTransport(quic) ignores cache and calls QUICProbe.
	rManual := sched.ProbeManualWithTransport(context.Background(), "example.com", 0, model.TransportQUIC)
	if rManual.Port != 443 || rManual.Transport != model.TransportQUIC || quicCalls.Load() != 2 {
		t.Errorf("ProbeManualWithTransport(quic) = %+v quicCalls=%d", rManual, quicCalls.Load())
	}

	// ProbeFresh with a different SNI bypasses cache.
	_ = sched.ProbeFresh(context.Background(), "1.1.1.1", 443, "other.example.com", model.TransportQUIC)
	if quicCalls.Load() != 3 {
		t.Errorf("ProbeFresh with different SNI expected 3 quicCalls, got %d", quicCalls.Load())
	}
}

