package probe

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"pqc-monitor/internal/model"
)

func TestProbeDestinationSNIAndCacheBypass(t *testing.T) {
	cert, _ := makeSelfSignedCert(t, []string{"api.example.com"}, "api.example.com")
	sniSeen := make(chan string, 4)
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
			sniSeen <- hello.ServerName
			if hello.ServerName != "api.example.com" {
				return nil, fmt.Errorf("unexpected SNI %q", hello.ServerName)
			}
			return &cert, nil
		},
	})
	if err != nil {
		t.Fatalf("tls.Listen failed: %v", err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				_ = c.(*tls.Conn).Handshake()
			}()
		}
	}()
	port := uint16(ln.Addr().(*net.TCPAddr).Port)

	sched := NewScheduler(SchedulerConfig{
		TLSPorts: []uint16{port},
		Timeout:  2 * time.Second,
	})
	// Seed a stale cached error under the name key; ProbeDestination must ignore it.
	key := cacheKey("api.example.com", port, model.TransportTCP)
	sched.putCache(key, model.ProbeResult{ServerState: model.ServerStateDesconocido, Error: "stale", SNI: "api.example.com"}, time.Hour)

	res := sched.ProbeDestination(context.Background(), "127.0.0.1", port, "api.example.com", model.TransportTCP)
	if res.ServerState != model.ServerStatePQC {
		t.Fatalf("ProbeDestination state = %q (err=%q reason=%q), want pqc", res.ServerState, res.Error, res.Reason)
	}
	if res.SNI != "api.example.com" {
		t.Errorf("result SNI = %q, want api.example.com", res.SNI)
	}
	select {
	case got := <-sniSeen:
		if got != "api.example.com" {
			t.Errorf("server saw SNI %q, want api.example.com", got)
		}
	case <-time.After(time.Second):
		t.Fatalf("local TLS server did not receive handshake")
	}
	// Fresh result was stored in cache under the same key.
	if cached, ok := sched.getCached(key); !ok || cached.ServerState != model.ServerStatePQC {
		t.Errorf("cache not updated with fresh result: %+v ok=%v", cached, ok)
	}

	// Excluded destinations short-circuit without probing.
	ex, err := ParseExclusions("127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	var calls atomic.Int32
	excludedSched := NewScheduler(SchedulerConfig{
		TLSPorts:   []uint16{443},
		Exclusions: ex,
		TLSProbe: func(_ context.Context, host string, port uint16, sni string) model.ProbeResult {
			calls.Add(1)
			return model.ProbeResult{Host: host, Port: port, Protocol: "tls", SNI: sni, ServerState: model.ServerStatePQC}
		},
	})
	excluded := excludedSched.ProbeDestination(context.Background(), "127.0.0.1", 443, "api.example.com", model.TransportTCP)
	if excluded.ServerState != model.ServerStateExcluido || calls.Load() != 0 {
		t.Errorf("excluded result = %+v calls=%d, want excluido without probing", excluded, calls.Load())
	}
}
