package capture

import (
	"context"
	"encoding/binary"
	"errors"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"pqc-monitor/internal/model"
)

// --- Regression: crafted packets must not panic the extractor ---------------------------

func TestTCPStreamBufHalfWindowOffsetDoesNotPanic(t *testing.T) {
	// seq = base + 2^31 makes int32(seq-base) == MinInt32, whose negation overflowed and
	// produced a negative make() length.
	var b tcpStreamBuf
	if !b.Add(1000, []byte{0x16, 0x03, 0x01}) {
		t.Fatal("first segment rejected")
	}
	_ = b.Add(1000+0x80000000, []byte{0x01, 0x02})
	_ = b.Add(1000+0x7fffffff, []byte{0x01, 0x02})
	base := uint32(1000)
	_ = b.Add(base-MaxFlowDirBytes-1, []byte{0x01})
	if got := b.Contiguous(); len(got) != 3 {
		t.Fatalf("contiguous prefix changed by out-of-window segments: %d bytes", len(got))
	}
}

func TestExtractorHalfWindowSeqFromNetworkDoesNotPanic(t *testing.T) {
	local, remote := [4]byte{10, 0, 0, 2}, [4]byte{10, 0, 0, 9}
	ext := NewExtractor(ExtractorConfig{TLSPorts: []uint16{443}})
	start := buildIPv4TCPFrame(LinkTypeRaw, local, remote, 50000, 443, 5000, []byte{0x16, 0x03, 0x01, 0x00, 0x10})
	evil := buildIPv4TCPFrame(LinkTypeRaw, local, remote, 50000, 443, 5000+0x80000000, []byte{0xAA})
	ext.ProcessPacket(RawPacket{Data: start, LinkType: LinkTypeRaw, Direction: DirOutgoing})
	ext.ProcessPacket(RawPacket{Data: evil, LinkType: LinkTypeRaw, Direction: DirOutgoing})
}

func TestParsePacketShortNullFrameDoesNotPanic(t *testing.T) {
	for _, data := range [][]byte{
		{0xff, 0xff, 0xff, 0xff}, // unknown AF, no IP byte: used to read data[4]
		{0x02, 0x00, 0x00, 0x00}, // AF_INET with empty payload
		{0x00, 0x00, 0x00},
	} {
		if _, ok := ParsePacket(data, LinkTypeNull); ok {
			t.Errorf("ParsePacket(%x) unexpectedly ok", data)
		}
	}
}

// --- Flow table is bounded --------------------------------------------------------------

func TestExtractorFlowTableIsBounded(t *testing.T) {
	local, remote := [4]byte{10, 0, 0, 2}, [4]byte{10, 0, 0, 9}
	ext := NewExtractor(ExtractorConfig{TLSPorts: []uint16{443}, MaxFlows: 8})
	const n = 50
	for i := 0; i < n; i++ {
		frame := buildIPv4TCPFrame(LinkTypeRaw, local, remote, uint16(40000+i), 443, 1, []byte{0x16, 0x03, 0x01, 0x00, 0x10})
		ext.ProcessPacket(RawPacket{Data: frame, LinkType: LinkTypeRaw, Direction: DirOutgoing})
		if got := ext.ActiveFlows(); got > 8 {
			t.Fatalf("after %d flows ActiveFlows=%d, want <= 8", i+1, got)
		}
	}
	if got := ext.EvictedFlows(); got != n-8 {
		t.Fatalf("EvictedFlows=%d, want %d", got, n-8)
	}
	if ext.order.Len() != len(ext.flows) {
		t.Fatalf("order list (%d) out of sync with flow map (%d)", ext.order.Len(), len(ext.flows))
	}
	// Expiring everything must leave both structures empty.
	ext.Expire(time.Now().Add(time.Hour))
	if ext.ActiveFlows() != 0 || ext.order.Len() != 0 {
		t.Fatalf("after Expire: flows=%d order=%d", ext.ActiveFlows(), ext.order.Len())
	}
}

// --- BPF filter stays correct with long port lists --------------------------------------

// runCBPF is a minimal classic-BPF interpreter covering the opcodes BuildBPFFilter emits.
// Out-of-bounds loads reject the packet, as the kernel does.
func runCBPF(t *testing.T, prog []BPFInstruction, pkt []byte) uint32 {
	t.Helper()
	var a, x uint32
	for pc := 0; pc < len(prog); pc++ {
		ins := prog[pc]
		switch ins.Code {
		case bpfLD | bpfH | bpfABS, bpfLD | bpfH | bpfIND:
			off := int(ins.K)
			if ins.Code&bpfIND != 0 {
				off += int(x)
			}
			if off+2 > len(pkt) {
				return 0
			}
			a = uint32(binary.BigEndian.Uint16(pkt[off:]))
		case bpfLD | bpfB | bpfABS, bpfLD | bpfB | bpfIND:
			off := int(ins.K)
			if ins.Code&bpfIND != 0 {
				off += int(x)
			}
			if off >= len(pkt) {
				return 0
			}
			a = uint32(pkt[off])
		case bpfLDX | bpfB | bpfMSH:
			if int(ins.K) >= len(pkt) {
				return 0
			}
			x = uint32(pkt[ins.K]&0x0f) * 4
		case bpfALU | bpfAND | bpfK:
			a &= ins.K
		case bpfJMP | bpfJA:
			pc += int(ins.K)
		case bpfJMP | bpfJEQ | bpfK:
			if a == ins.K {
				pc += int(ins.Jt)
			} else {
				pc += int(ins.Jf)
			}
		case bpfRET | bpfK:
			return ins.K
		default:
			t.Fatalf("unsupported opcode 0x%x at %d", ins.Code, pc)
		}
	}
	t.Fatal("program fell off the end")
	return 0
}

func buildIPv6UDPFrame(lt LinkType, srcPort, dstPort uint16, payload []byte) []byte {
	ip := make([]byte, 40+8+len(payload))
	ip[0] = 0x60
	binary.BigEndian.PutUint16(ip[4:6], uint16(8+len(payload)))
	ip[6] = ipProtoUDP
	ip[7] = 64
	ip[23] = 1 // src ::1-ish
	ip[39] = 2
	udp := ip[40:]
	binary.BigEndian.PutUint16(udp[0:2], srcPort)
	binary.BigEndian.PutUint16(udp[2:4], dstPort)
	binary.BigEndian.PutUint16(udp[4:6], uint16(8+len(payload)))
	copy(udp[8:], payload)
	if lt == LinkTypeNull {
		out := make([]byte, 4+len(ip))
		binary.LittleEndian.PutUint32(out[0:4], 30) // AF_INET6 (darwin)
		copy(out[4:], ip)
		return out
	}
	return wrapL2(lt, ip, 0x86dd)
}

func TestBuildBPFFilterLongPortListsStayCorrect(t *testing.T) {
	tcpPorts := []uint16{443, 8443, 993, 995, 465, 636, 853, 5223, 22}
	var quicPorts []uint16
	for p := uint16(10000); p < 10060; p++ { // 9 TCP + 60 QUIC ports used to wrap Jt/Jf
		quicPorts = append(quicPorts, p)
	}
	local, remote := [4]byte{10, 0, 0, 2}, [4]byte{10, 0, 0, 9}
	quicInitial := []byte{0xc3, 0, 0, 0, 1}

	for _, lt := range []LinkType{LinkTypeEthernet, LinkTypeNull, LinkTypeRaw} {
		prog := BuildBPFFilter(lt, tcpPorts, quicPorts)
		if len(prog) == 1 {
			t.Fatalf("lt=%d: unexpected accept-all fallback for %d ports", lt, len(tcpPorts)+len(quicPorts))
		}
		cases := []struct {
			name string
			pkt  []byte
			want bool
		}{
			{"v4 tcp first port", buildIPv4TCPFrame(lt, local, remote, 50000, 443, 1, []byte{1}), true},
			{"v4 tcp last port (src)", buildIPv4TCPFrame(lt, remote, local, 22, 50000, 1, []byte{1}), true},
			{"v4 tcp other port", buildIPv4TCPFrame(lt, local, remote, 50000, 80, 1, []byte{1}), false},
			{"v4 quic last port", buildIPv4UDPFrame(lt, local, remote, 50000, 10059, quicInitial), true},
			{"v4 quic not initial", buildIPv4UDPFrame(lt, local, remote, 50000, 10059, []byte{0x40, 1}), false},
			{"v4 udp other port", buildIPv4UDPFrame(lt, local, remote, 50000, 5353, quicInitial), false},
			{"v6 quic last port", buildIPv6UDPFrame(lt, 50000, 10059, quicInitial), true},
			{"v6 udp other port", buildIPv6UDPFrame(lt, 50000, 5353, quicInitial), false},
			{"v4 dns query", buildIPv4UDPFrame(lt, local, remote, 50000, 53, []byte{0x12, 0x34, 0x01, 0x00}), true},
			{"v4 dns response", buildIPv4UDPFrame(lt, remote, local, 53, 50000, []byte{0x12, 0x34, 0x81, 0x80}), true},
			{"v4 dns over tcp", buildIPv4TCPFrame(lt, remote, local, 53, 50000, 1, []byte{0, 12}), true},
			{"v4 mdns rejected", buildIPv4UDPFrame(lt, local, remote, 5353, 5353, []byte{0, 0, 0x84, 0}), false},
			{"v6 dns query", buildIPv6UDPFrame(lt, 50000, 53, []byte{0x12, 0x34, 0x01, 0x00}), true},
			{"v6 dns response", buildIPv6UDPFrame(lt, 53, 50000, []byte{0x12, 0x34, 0x81, 0x80}), true},
		}
		for _, tc := range cases {
			got := runCBPF(t, prog, tc.pkt) != 0
			if got != tc.want {
				t.Errorf("lt=%d %s: accepted=%v want %v", lt, tc.name, got, tc.want)
			}
		}
	}

	// Port lists too long for 8-bit jumps fall back to accept-all instead of a wrong filter.
	var many []uint16
	for p := uint16(20000); p < 20300; p++ {
		many = append(many, p)
	}
	prog := BuildBPFFilter(LinkTypeRaw, tcpPorts, many)
	if len(prog) != 1 || prog[0].Code != bpfRET|bpfK || prog[0].K == 0 {
		t.Fatalf("expected accept-all fallback, got %d instructions", len(prog))
	}
}

// --- Manager lifecycle and panic containment --------------------------------------------

func TestManagerConcurrentStartOpensSourcesOnce(t *testing.T) {
	var opens atomic.Int32
	var mu sync.Mutex
	var srcs []*memorySource
	mgr := NewManager(ManagerConfig{
		SourceFactory: func(_ ManagerConfig) ([]Source, error) {
			opens.Add(1)
			time.Sleep(20 * time.Millisecond) // widen the race window
			s := newMemorySource("en0", LinkTypeRaw, nil)
			mu.Lock()
			srcs = append(srcs, s)
			mu.Unlock()
			return []Source{s}, nil
		},
	})

	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			mgr.Start(context.Background())
		}()
	}
	wg.Wait()
	if got := opens.Load(); got != 1 {
		t.Fatalf("SourceFactory called %d times, want 1", got)
	}

	done := make(chan struct{})
	go func() {
		mgr.Stop()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("Stop hung after concurrent Start")
	}
	mu.Lock()
	defer mu.Unlock()
	for _, s := range srcs {
		if !s.closed {
			t.Fatal("a capture source was left open")
		}
	}
}

type panicSource struct {
	mu     sync.Mutex
	reads  int
	closed bool
	wake   chan struct{}
}

func (p *panicSource) Open() error { return nil }
func (p *panicSource) ReadPacket() (RawPacket, error) {
	p.mu.Lock()
	p.reads++
	n, closed := p.reads, p.closed
	p.mu.Unlock()
	if closed {
		return RawPacket{}, net.ErrClosed
	}
	if n == 1 {
		panic("simulated decoder bug")
	}
	<-p.wake
	return RawPacket{}, net.ErrClosed
}
func (p *panicSource) Close() error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if !p.closed {
		p.closed = true
		close(p.wake)
	}
	return nil
}
func (p *panicSource) LinkType() LinkType { return LinkTypeRaw }
func (p *panicSource) Interface() string  { return "en0" }

func TestManagerRecoversReaderPanic(t *testing.T) {
	src := &panicSource{wake: make(chan struct{})}
	mgr := NewManager(ManagerConfig{
		SourceFactory: func(_ ManagerConfig) ([]Source, error) { return []Source{src}, nil },
	})
	if st := mgr.Start(context.Background()); st.State != model.CaptureStateActiva {
		t.Fatalf("Start = %+v", st)
	}
	deadline := time.Now().Add(2 * time.Second)
	for mgr.RecoveredPanics() == 0 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if mgr.RecoveredPanics() == 0 {
		t.Fatal("reader panic was not recovered")
	}
	if st := mgr.Stop(); st.State != model.CaptureStateDesactivada {
		t.Fatalf("Stop = %+v", st)
	}
}

func TestReadPacketSafeConvertsPanic(t *testing.T) {
	mgr := NewManager(ManagerConfig{})
	_, err := mgr.readPacketSafe(&panicSource{wake: make(chan struct{})})
	if !errors.Is(err, errReaderPanic) {
		t.Fatalf("err = %v, want errReaderPanic", err)
	}
}

func TestBuildBPFFilterDNSWithoutQUICPorts(t *testing.T) {
	local, remote := [4]byte{10, 0, 0, 2}, [4]byte{10, 0, 0, 9}
	for _, lt := range []LinkType{LinkTypeEthernet, LinkTypeNull, LinkTypeRaw} {
		prog := BuildBPFFilter(lt, nil, nil)
		if runCBPF(t, prog, buildIPv4UDPFrame(lt, remote, local, 53, 50000, []byte{1, 2, 0x81, 0x80})) == 0 {
			t.Errorf("lt=%d: DNS response rejected with no QUIC ports", lt)
		}
		if runCBPF(t, prog, buildIPv6UDPFrame(lt, 50000, 53, []byte{1, 2, 1, 0})) == 0 {
			t.Errorf("lt=%d: IPv6 DNS query rejected with no QUIC ports", lt)
		}
		if runCBPF(t, prog, buildIPv4UDPFrame(lt, local, remote, 50000, 443, []byte{0xc3, 0, 0, 0, 1})) != 0 {
			t.Errorf("lt=%d: QUIC accepted with no QUIC ports", lt)
		}
		if runCBPF(t, prog, buildIPv4TCPFrame(lt, local, remote, 50000, 53, 1, []byte{0, 12})) == 0 {
			t.Errorf("lt=%d: DNS over TCP rejected with no TCP ports", lt)
		}
	}
}
