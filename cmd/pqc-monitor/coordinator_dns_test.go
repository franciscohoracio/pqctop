package main

import (
	"context"
	"net"
	"net/netip"
	"sync"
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

// idleSource is a capture source that yields no packets until closed.
type idleSource struct {
	once sync.Once
	done chan struct{}
}

func newIdleSource() *idleSource { return &idleSource{done: make(chan struct{})} }

func (s *idleSource) Open() error { return nil }
func (s *idleSource) ReadPacket() (capture.RawPacket, error) {
	<-s.done
	return capture.RawPacket{}, net.ErrClosed
}
func (s *idleSource) Close() error               { s.once.Do(func() { close(s.done) }); return nil }
func (s *idleSource) LinkType() capture.LinkType { return capture.LinkTypeRaw }
func (s *idleSource) Interface() string          { return "en0" }

type dnsTestRig struct {
	coord    *coordinator
	st       *store.Store
	resolver *names.Resolver

	mu    sync.Mutex
	conns []sockets.RawConnection
	snis  map[string]string // probed ip -> SNI
}

func newDNSTestRig(t *testing.T) *dnsTestRig {
	t.Helper()
	r := &dnsTestRig{snis: map[string]string{}}
	poller := sockets.NewPoller(
		sockets.WithConnLister(func(_ context.Context) ([]sockets.RawConnection, error) {
			r.mu.Lock()
			defer r.mu.Unlock()
			return append([]sockets.RawConnection(nil), r.conns...), nil
		}),
		sockets.WithProcInspector(func(_ context.Context, _ int32) sockets.ProcessInfo {
			return sockets.ProcessInfo{Name: "chrome", Executable: "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"}
		}),
	)
	r.resolver = names.NewResolver(
		names.WithDNSCacheReader(func() map[string]string { return nil }),
		names.WithLookupBackend(fakeLookupBackend{}),
	)
	sched := probe.NewScheduler(probe.SchedulerConfig{
		TLSProbe: func(_ context.Context, host string, port uint16, sni string) model.ProbeResult {
			r.mu.Lock()
			r.snis[host] = sni
			r.mu.Unlock()
			res := model.ProbeResult{Host: host, Port: port, Protocol: "tls", SNI: sni, TLSVersion: model.TLSVersion13}
			if sni == "" {
				// Google front ends answer a no-SNI handshake with a placeholder certificate.
				res.Certificate = &model.CertInfo{Subject: "invalid2.invalid", DNSNames: []string{"invalid2.invalid"}}
			}
			return res
		},
	})
	r.st = store.New()
	t.Cleanup(r.st.Close)
	capMgr := capture.NewManager(capture.ManagerConfig{
		SourceFactory: func(_ capture.ManagerConfig) ([]capture.Source, error) {
			return []capture.Source{newIdleSource()}, nil
		},
	})
	r.coord = newCoordinator(poller, r.resolver, sched, clientcap.NewDetector(), r.st).withCapture(capMgr)
	if st := r.coord.SetCapture(context.Background(), true); st.State != model.CaptureStateActiva {
		t.Fatalf("capture not active: %+v", st)
	}
	t.Cleanup(r.coord.stopCaptureLoop)
	return r
}

func (r *dnsTestRig) setConns(ips ...string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.conns = nil
	for i, ip := range ips {
		r.conns = append(r.conns, sockets.RawConnection{PID: int32(100 + i), RemoteIP: ip, RemotePort: 443, Status: "ESTABLISHED"})
	}
}

func (r *dnsTestRig) conn(t *testing.T, ip string) model.Connection {
	t.Helper()
	for _, c := range r.st.Snapshot().Connections {
		if c.RemoteIP == ip {
			return c
		}
	}
	t.Fatalf("no connection to %s in snapshot", ip)
	return model.Connection{}
}

func answer(name string, ips ...string) capture.DNSAnswer {
	ans := capture.DNSAnswer{Name: name, ObservedAt: time.Now()}
	for _, ip := range ips {
		ans.Addrs = append(ans.Addrs, netip.MustParseAddr(ip))
	}
	return ans
}

func TestCoordinatorDNSAnswerRenamesCertificateNamedConnection(t *testing.T) {
	r := newDNSTestRig(t)
	r.setConns("142.250.1.1")
	if err := r.coord.pollAndEnrichOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	// The placeholder certificate no longer names the destination.
	if c := r.conn(t, "142.250.1.1"); c.Hostname != "" {
		t.Fatalf("placeholder certificate named the connection: %q (%s)", c.Hostname, c.NameSource)
	}

	r.coord.handleDNSAnswer(answer("www.youtube.com", "142.250.1.1"))
	c := r.conn(t, "142.250.1.1")
	if c.Hostname != "www.youtube.com" || c.NameSource != model.NameSourceDNSObservado || c.NameConfidence != model.NameConfidenceAlta {
		t.Fatalf("connection = %q (%s, %s), want www.youtube.com dns-observado/alta", c.Hostname, c.NameSource, c.NameConfidence)
	}

	// A later answer for the same shared IP keeps the existing connection's name.
	r.coord.handleDNSAnswer(answer("fonts.gstatic.com", "142.250.1.1"))
	if c := r.conn(t, "142.250.1.1"); c.Hostname != "www.youtube.com" {
		t.Fatalf("shared IP renamed the connection to %q", c.Hostname)
	}
}

func TestCoordinatorDNSAnswerNamesNewConnectionsAndProbes(t *testing.T) {
	r := newDNSTestRig(t)
	// Resolution observed before the connection exists: nothing reaches the snapshot.
	r.coord.handleDNSAnswer(answer("mail.google.com", "142.250.2.2"))
	r.coord.handleDNSAnswer(answer("tracker.example.org", "203.0.113.5"))
	if n := len(r.st.Snapshot().Connections); n != 0 {
		t.Fatalf("DNS answers without connections created %d snapshot entries", n)
	}

	r.setConns("142.250.2.2")
	if err := r.coord.pollAndEnrichOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	c := r.conn(t, "142.250.2.2")
	if c.Hostname != "mail.google.com" || c.NameSource != model.NameSourceDNSObservado {
		t.Fatalf("new connection = %q (%s), want mail.google.com dns-observado", c.Hostname, c.NameSource)
	}
	r.mu.Lock()
	sni := r.snis["142.250.2.2"]
	r.mu.Unlock()
	if sni != "mail.google.com" {
		t.Fatalf("probe SNI = %q, want mail.google.com", sni)
	}
	for _, conn := range r.st.Snapshot().Connections {
		if conn.Hostname == "tracker.example.org" {
			t.Fatalf("name without a connection leaked into the snapshot")
		}
	}
}

func TestCoordinatorDNSNamesClearedWhenCaptureStops(t *testing.T) {
	r := newDNSTestRig(t)
	r.coord.handleDNSAnswer(answer("mail.google.com", "142.250.3.3"))
	if _, ok := r.resolver.ObservedName("142.250.3.3"); !ok {
		t.Fatalf("observed name not recorded")
	}

	r.coord.SetCapture(context.Background(), false)
	if _, ok := r.resolver.ObservedName("142.250.3.3"); ok {
		t.Fatalf("observed name survived stopping capture")
	}
	if got := r.resolver.Resolve(context.Background(), "142.250.3.3"); got.Source == model.NameSourceDNSObservado {
		t.Fatalf("Resolve still returns the observed name: %+v", got)
	}

	// An answer still queued when capture stopped is ignored.
	r.coord.handleDNSAnswer(answer("late.example.org", "142.250.3.3"))
	if _, ok := r.resolver.ObservedName("142.250.3.3"); ok {
		t.Fatalf("answer applied after capture stopped")
	}
}
