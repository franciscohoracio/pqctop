package capture

import (
	"context"
	"encoding/binary"
	"net/netip"
	"testing"
	"time"

	"pqc-monitor/internal/model"
)

var (
	dnsLocal    = [4]byte{192, 168, 1, 10}
	dnsResolver = [4]byte{192, 168, 1, 1}
	dnsT0       = time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
)

func dnsQueryPacket(id uint16, name string, srcPort uint16, at time.Time) RawPacket {
	msg := newDNSMessage(id, false, 0, 0).question(name, dnsTypeA).buf
	return RawPacket{
		Data:     buildIPv4UDPFrame(LinkTypeRaw, dnsLocal, dnsResolver, srcPort, 53, msg),
		LinkType: LinkTypeRaw, Direction: DirOutgoing, CapturedAt: at,
	}
}

func dnsResponsePacket(id uint16, name, ip string, dstPort uint16, rcode uint8, at time.Time) RawPacket {
	b := newDNSMessage(id, true, rcode, 0).question(name, dnsTypeA)
	if rcode == 0 {
		b.a(name, ip)
		binary.BigEndian.PutUint16(b.buf[6:], 1)
	}
	return RawPacket{
		Data:     buildIPv4UDPFrame(LinkTypeRaw, dnsResolver, dnsLocal, 53, dstPort, b.buf),
		LinkType: LinkTypeRaw, Direction: DirIncoming, CapturedAt: at,
	}
}

func newDNSTestExtractor(maxQueries int) *Extractor {
	return NewExtractor(ExtractorConfig{
		LocalIPs:      map[netip.Addr]struct{}{netip.AddrFrom4(dnsLocal): {}},
		MaxDNSQueries: maxQueries,
		Clock:         func() time.Time { return dnsT0 },
	})
}

func TestExtractorDNSCorrelation(t *testing.T) {
	tests := []struct {
		name    string
		query   RawPacket
		resp    RawPacket
		wantAns bool
	}{
		{
			name:    "response to an observed query is accepted",
			query:   dnsQueryPacket(0x1111, "www.youtube.com", 50000, dnsT0),
			resp:    dnsResponsePacket(0x1111, "www.youtube.com", "142.250.1.1", 50000, 0, dnsT0.Add(30*time.Millisecond)),
			wantAns: true,
		},
		{
			name:  "different identifier",
			query: dnsQueryPacket(0x1111, "www.youtube.com", 50000, dnsT0),
			resp:  dnsResponsePacket(0x2222, "www.youtube.com", "142.250.1.1", 50000, 0, dnsT0.Add(time.Millisecond)),
		},
		{
			name:  "different question name",
			query: dnsQueryPacket(0x1111, "www.youtube.com", 50000, dnsT0),
			resp:  dnsResponsePacket(0x1111, "evil.example.org", "203.0.113.9", 50000, 0, dnsT0.Add(time.Millisecond)),
		},
		{
			name:  "different client port",
			query: dnsQueryPacket(0x1111, "www.youtube.com", 50000, dnsT0),
			resp:  dnsResponsePacket(0x1111, "www.youtube.com", "142.250.1.1", 50001, 0, dnsT0.Add(time.Millisecond)),
		},
		{
			name:  "late response (6 s)",
			query: dnsQueryPacket(0x1111, "www.youtube.com", 50000, dnsT0),
			resp:  dnsResponsePacket(0x1111, "www.youtube.com", "142.250.1.1", 50000, 0, dnsT0.Add(6*time.Second)),
		},
		{
			name:  "NXDOMAIN",
			query: dnsQueryPacket(0x1111, "nope.example.org", 50000, dnsT0),
			resp:  dnsResponsePacket(0x1111, "nope.example.org", "", 50000, 3, dnsT0.Add(time.Millisecond)),
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			e := newDNSTestExtractor(0)
			if obs := e.ProcessPacket(tt.query); obs != nil {
				t.Fatalf("DNS query produced a handshake observation")
			}
			e.ProcessPacket(tt.resp)
			got := e.TakeDNSAnswers()
			if !tt.wantAns {
				if len(got) != 0 {
					t.Fatalf("expected no answer, got %+v", got)
				}
				return
			}
			if len(got) != 1 || got[0].Name != "www.youtube.com" || len(got[0].Addrs) != 1 || got[0].Addrs[0].String() != "142.250.1.1" {
				t.Fatalf("unexpected answers %+v", got)
			}
			if again := e.TakeDNSAnswers(); len(again) != 0 {
				t.Errorf("TakeDNSAnswers did not clear the queue")
			}
		})
	}
}

func TestExtractorDNSUnsolicitedAndDirection(t *testing.T) {
	e := newDNSTestExtractor(0)
	// Unsolicited response.
	e.ProcessPacket(dnsResponsePacket(0x3333, "bank.example.com", "203.0.113.66", 50000, 0, dnsT0))
	if got := e.TakeDNSAnswers(); len(got) != 0 {
		t.Fatalf("unsolicited response accepted: %+v", got)
	}
	// A query received by this host (acting as a server) is not tracked.
	in := dnsQueryPacket(0x4444, "www.youtube.com", 50000, dnsT0)
	in.Direction = DirIncoming
	e.ProcessPacket(in)
	if n := e.PendingDNSQueries(); n != 0 {
		t.Fatalf("incoming query tracked as ours: %d pending", n)
	}
	// A response is consumed once: a duplicate (replay) is ignored.
	e.ProcessPacket(dnsQueryPacket(0x5555, "www.youtube.com", 50000, dnsT0))
	resp := dnsResponsePacket(0x5555, "www.youtube.com", "142.250.1.1", 50000, 0, dnsT0)
	e.ProcessPacket(resp)
	e.ProcessPacket(resp)
	if got := e.TakeDNSAnswers(); len(got) != 1 {
		t.Fatalf("expected exactly one answer, got %d", len(got))
	}
}

func TestExtractorDNSTCP(t *testing.T) {
	e := newDNSTestExtractor(0)
	frame := func(msg []byte) []byte {
		return append(binary.BigEndian.AppendUint16(nil, uint16(len(msg))), msg...)
	}
	q := newDNSMessage(9, false, 0, 0).question("big.example.org", dnsTypeA).buf
	r := newDNSMessage(9, true, 0, 1).question("big.example.org", dnsTypeA).a("big.example.org", "198.51.100.4").buf
	e.ProcessPacket(RawPacket{Data: buildIPv4TCPFrame(LinkTypeRaw, dnsLocal, dnsResolver, 50100, 53, 1, frame(q)), LinkType: LinkTypeRaw, Direction: DirOutgoing, CapturedAt: dnsT0})
	e.ProcessPacket(RawPacket{Data: buildIPv4TCPFrame(LinkTypeRaw, dnsResolver, dnsLocal, 53, 50100, 1, frame(r)), LinkType: LinkTypeRaw, Direction: DirIncoming, CapturedAt: dnsT0})
	if got := e.TakeDNSAnswers(); len(got) != 1 || got[0].Addrs[0].String() != "198.51.100.4" {
		t.Fatalf("TCP DNS answer not accepted: %+v", got)
	}

	// A response split across two segments is dropped.
	e.ProcessPacket(RawPacket{Data: buildIPv4TCPFrame(LinkTypeRaw, dnsLocal, dnsResolver, 50101, 53, 1, frame(q)), LinkType: LinkTypeRaw, Direction: DirOutgoing, CapturedAt: dnsT0})
	fr := frame(r)
	e.ProcessPacket(RawPacket{Data: buildIPv4TCPFrame(LinkTypeRaw, dnsResolver, dnsLocal, 53, 50101, 1, fr[:10]), LinkType: LinkTypeRaw, Direction: DirIncoming, CapturedAt: dnsT0})
	e.ProcessPacket(RawPacket{Data: buildIPv4TCPFrame(LinkTypeRaw, dnsResolver, dnsLocal, 53, 50101, 11, fr[10:]), LinkType: LinkTypeRaw, Direction: DirIncoming, CapturedAt: dnsT0})
	if got := e.TakeDNSAnswers(); len(got) != 0 {
		t.Fatalf("split TCP response accepted: %+v", got)
	}
}

func TestExtractorDNSPendingCapAndExpiry(t *testing.T) {
	e := newDNSTestExtractor(4)
	for i := 0; i < 5; i++ {
		e.ProcessPacket(dnsQueryPacket(uint16(100+i), "a.example.org", uint16(50000+i), dnsT0.Add(time.Duration(i)*time.Millisecond)))
	}
	if n := e.PendingDNSQueries(); n != 4 {
		t.Fatalf("pending = %d, want cap 4", n)
	}
	if ev := e.EvictedFlows(); ev != 1 {
		t.Fatalf("evicted = %d, want 1 (counted as dropped)", ev)
	}
	// The first (oldest) query was evicted: its response is no longer accepted.
	e.ProcessPacket(dnsResponsePacket(100, "a.example.org", "192.0.2.1", 50000, 0, dnsT0.Add(10*time.Millisecond)))
	if got := e.TakeDNSAnswers(); len(got) != 0 {
		t.Fatalf("response to evicted query accepted")
	}
	// Expire after the window drops the rest.
	e.Expire(dnsT0.Add(DNSQueryWindow + time.Second))
	if n := e.PendingDNSQueries(); n != 0 {
		t.Fatalf("pending after expiry = %d, want 0", n)
	}

	if DefaultMaxPendingDNSQueries != 1024 {
		t.Fatalf("default pending cap = %d, want 1024", DefaultMaxPendingDNSQueries)
	}
}

func TestManagerEmitsDNSAnswers(t *testing.T) {
	now := time.Now()
	src := newMemorySource("en0", LinkTypeRaw, []RawPacket{
		dnsQueryPacket(0x7777, "mail.google.com", 53001, now),
		dnsResponsePacket(0x7777, "mail.google.com", "142.250.2.2", 53001, 0, now.Add(20*time.Millisecond)),
	})
	mgr := NewManager(ManagerConfig{
		SourceFactory: func(_ ManagerConfig) ([]Source, error) { return []Source{src}, nil },
	})
	if st := mgr.Start(context.Background()); st.State != model.CaptureStateActiva {
		t.Fatalf("capture not active: %+v", st)
	}
	defer mgr.Stop()

	select {
	case ans := <-mgr.DNSAnswers():
		if ans.Name != "mail.google.com" || len(ans.Addrs) != 1 || ans.Addrs[0].String() != "142.250.2.2" {
			t.Fatalf("unexpected DNS answer %+v", ans)
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("timed out waiting for DNS answer")
	}
}
