package capture

import (
	"bytes"
	"context"
	"encoding/binary"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"pqc-monitor/internal/handshake"
	"pqc-monitor/internal/model"
)

// Helper builders for synthetic IPv4+TCP/UDP Ethernet/RAW frames (pure in-memory, no I/O).
func buildIPv4TCPFrame(lt LinkType, srcIP, dstIP [4]byte, srcPort, dstPort uint16, seq uint32, payload []byte) []byte {
	tcpLen := 20 + len(payload)
	ipLen := 20 + tcpLen

	ip := make([]byte, ipLen)
	ip[0] = 0x45 // IPv4, IHL=5
	binary.BigEndian.PutUint16(ip[2:4], uint16(ipLen))
	ip[8] = 64
	ip[9] = ipProtoTCP
	copy(ip[12:16], srcIP[:])
	copy(ip[16:20], dstIP[:])

	tcp := ip[20:]
	binary.BigEndian.PutUint16(tcp[0:2], srcPort)
	binary.BigEndian.PutUint16(tcp[2:4], dstPort)
	binary.BigEndian.PutUint32(tcp[4:8], seq)
	tcp[12] = 0x50 // Data offset = 5 (20 bytes)
	tcp[13] = 0x18 // PSH|ACK
	copy(tcp[20:], payload)

	return wrapL2(lt, ip, 0x0800)
}

func buildIPv4UDPFrame(lt LinkType, srcIP, dstIP [4]byte, srcPort, dstPort uint16, payload []byte) []byte {
	udpLen := 8 + len(payload)
	ipLen := 20 + udpLen

	ip := make([]byte, ipLen)
	ip[0] = 0x45
	binary.BigEndian.PutUint16(ip[2:4], uint16(ipLen))
	ip[8] = 64
	ip[9] = ipProtoUDP
	copy(ip[12:16], srcIP[:])
	copy(ip[16:20], dstIP[:])

	udp := ip[20:]
	binary.BigEndian.PutUint16(udp[0:2], srcPort)
	binary.BigEndian.PutUint16(udp[2:4], dstPort)
	binary.BigEndian.PutUint16(udp[4:6], uint16(udpLen))
	copy(udp[8:], payload)

	return wrapL2(lt, ip, 0x0800)
}

func wrapL2(lt LinkType, ip []byte, etherType uint16) []byte {
	switch lt {
	case LinkTypeEthernet:
		eth := make([]byte, 14+len(ip))
		binary.BigEndian.PutUint16(eth[12:14], etherType)
		copy(eth[14:], ip)
		return eth
	case LinkTypeNull:
		out := make([]byte, 4+len(ip))
		binary.LittleEndian.PutUint32(out[0:4], 2) // AF_INET
		copy(out[4:], ip)
		return out
	default:
		return ip
	}
}

func loadHandshakeFixture(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "handshake", "testdata", name))
	if err != nil {
		t.Fatalf("read fixture %s: %v", name, err)
	}
	return b
}

func buildTestSSHKEXINIT(banner string, kexAlgs []string) []byte {
	var body bytes.Buffer
	body.WriteByte(20)
	body.Write(make([]byte, 16))
	writeNL := func(items []string) {
		s := strings.Join(items, ",")
		var lb [4]byte
		binary.BigEndian.PutUint32(lb[:], uint32(len(s)))
		body.Write(lb[:])
		body.WriteString(s)
	}
	writeNL(kexAlgs)
	writeNL([]string{"ssh-ed25519"})
	for i := 0; i < 8; i++ {
		writeNL(nil)
	}
	body.WriteByte(0)
	body.Write(make([]byte, 4))

	padLen := 8
	pktLen := uint32(1 + body.Len() + padLen)
	var wire bytes.Buffer
	wire.WriteString(banner + "\r\n")
	var lb [4]byte
	binary.BigEndian.PutUint32(lb[:], pktLen)
	wire.Write(lb[:])
	wire.WriteByte(byte(padLen))
	wire.Write(body.Bytes())
	wire.Write(make([]byte, padLen))
	return wire.Bytes()
}

type memorySource struct {
	iface  string
	lt     LinkType
	pkts   []RawPacket
	mu     sync.Mutex
	idx    int
	closed bool
	wake   chan struct{}
}

func newMemorySource(iface string, lt LinkType, pkts []RawPacket) *memorySource {
	return &memorySource{
		iface: iface,
		lt:    lt,
		pkts:  pkts,
		wake:  make(chan struct{}),
	}
}

func (m *memorySource) Open() error { return nil }

func (m *memorySource) ReadPacket() (RawPacket, error) {
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return RawPacket{}, net.ErrClosed
	}
	if m.idx < len(m.pkts) {
		p := m.pkts[m.idx]
		m.idx++
		m.mu.Unlock()
		return p, nil
	}
	m.mu.Unlock()
	<-m.wake
	return RawPacket{}, net.ErrClosed
}

func (m *memorySource) Close() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.closed {
		m.closed = true
		close(m.wake)
	}
	return nil
}

func (m *memorySource) LinkType() LinkType { return m.lt }
func (m *memorySource) Interface() string  { return m.iface }

func TestExtractorTLSSplitOutOfOrderHRRAndFastPath(t *testing.T) {
	now := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
	localIP := [4]byte{192, 168, 1, 10}
	remoteIP := [4]byte{1, 1, 1, 1}

	ext := NewExtractor(ExtractorConfig{
		TLSPorts: []uint16{443},
		LocalIPs: map[netip.Addr]struct{}{netip.AddrFrom4(localIP): {}},
		Clock:    func() time.Time { return now },
	})

	// 1. Encrypted application data on untracked flow -> dropped on fast path (0 active flows).
	appData := buildIPv4TCPFrame(LinkTypeEthernet, localIP, remoteIP, 55000, 443, 1000, []byte{0x17, 0x03, 0x03, 0x00, 0x10, 1, 2, 3, 4})
	if obs := ext.ProcessPacket(RawPacket{Data: appData, LinkType: LinkTypeEthernet, CapturedAt: now}); obs != nil {
		t.Fatalf("expected nil for encrypted application data")
	}
	if ext.ActiveFlows() != 0 {
		t.Fatalf("ActiveFlows = %d after app data, want 0", ext.ActiveFlows())
	}

	// 2. ClientHello split into two TCP segments arriving OUT OF ORDER (second segment after first starts flow).
	ch := loadHandshakeFixture(t, "clienthello_chrome.bin")
	sh := loadHandshakeFixture(t, "serverhello_cloudflare.bin")
	split := len(ch) / 2
	// Send part 1 (starts flow) then part 3 then part 2 (out of order).
	part1 := ch[:split/2]
	part2 := ch[split/2 : split]
	part3 := ch[split:]

	seg1 := buildIPv4TCPFrame(LinkTypeEthernet, localIP, remoteIP, 55001, 443, 100, part1)
	seg3 := buildIPv4TCPFrame(LinkTypeEthernet, localIP, remoteIP, 55001, 443, 100+uint32(len(part1)+len(part2)), part3)
	seg2 := buildIPv4TCPFrame(LinkTypeEthernet, localIP, remoteIP, 55001, 443, 100+uint32(len(part1)), part2)
	srvSeg := buildIPv4TCPFrame(LinkTypeEthernet, remoteIP, localIP, 443, 55001, 5000, sh)

	if obs := ext.ProcessPacket(RawPacket{Data: seg1, LinkType: LinkTypeEthernet, CapturedAt: now}); obs != nil {
		t.Fatalf("unexpected early obs on seg1")
	}
	if obs := ext.ProcessPacket(RawPacket{Data: seg3, LinkType: LinkTypeEthernet, CapturedAt: now}); obs != nil {
		t.Fatalf("unexpected early obs on seg3")
	}
	if obs := ext.ProcessPacket(RawPacket{Data: seg2, LinkType: LinkTypeEthernet, CapturedAt: now}); obs != nil {
		t.Fatalf("unexpected early obs on seg2 (no ServerHello yet)")
	}
	obs := ext.ProcessPacket(RawPacket{Data: srvSeg, LinkType: LinkTypeEthernet, CapturedAt: now})
	if obs == nil {
		t.Fatalf("expected complete TLS observation after ServerHello")
	}
	if obs.Observation.SelectedGroup != "X25519MLKEM768" || !obs.Observation.ClientOfferedPQC || !obs.Observation.ECH || obs.Observation.SNI != "cloudflare-ech.com" {
		t.Errorf("unexpected TLS observation: %+v", obs.Observation)
	}
	if ext.ActiveFlows() != 0 {
		t.Errorf("expected flow to be removed upon completion, ActiveFlows=%d", ext.ActiveFlows())
	}

	// 3. HelloRetryRequest followed by final ServerHello.
	hrr := loadHandshakeFixture(t, "serverhello_hrr.bin")
	chFF := loadHandshakeFixture(t, "clienthello_firefox.bin")
	cPkt := buildIPv4TCPFrame(LinkTypeNull, localIP, remoteIP, 55002, 443, 1, chFF)
	hrrPkt := buildIPv4TCPFrame(LinkTypeNull, remoteIP, localIP, 443, 55002, 10, hrr)
	finalSHPkt := buildIPv4TCPFrame(LinkTypeNull, remoteIP, localIP, 443, 55002, 10+uint32(len(hrr)), sh)

	ext.ProcessPacket(RawPacket{Data: cPkt, LinkType: LinkTypeNull, CapturedAt: now})
	if obs := ext.ProcessPacket(RawPacket{Data: hrrPkt, LinkType: LinkTypeNull, CapturedAt: now}); obs != nil {
		t.Fatalf("HRR alone must not complete handshake")
	}
	obsHRR := ext.ProcessPacket(RawPacket{Data: finalSHPkt, LinkType: LinkTypeNull, CapturedAt: now})
	if obsHRR == nil || obsHRR.Observation.SelectedGroup != "X25519MLKEM768" {
		t.Fatalf("expected final ServerHello after HRR, got %+v", obsHRR)
	}

	// 4. Incomplete handshake expires after 10s -> partial observation emitted & flow removed.
	cOnly := buildIPv4TCPFrame(LinkTypeRaw, localIP, remoteIP, 55003, 443, 1, chFF)
	ext.ProcessPacket(RawPacket{Data: cOnly, LinkType: LinkTypeRaw, CapturedAt: now})
	if ext.ActiveFlows() != 1 {
		t.Fatalf("expected 1 active flow before expiry")
	}
	if partials := ext.Expire(now.Add(5 * time.Second)); len(partials) != 0 {
		t.Fatalf("should not expire before 10s")
	}
	partials := ext.Expire(now.Add(11 * time.Second))
	if len(partials) != 1 || !partials[0].Observation.Partial || !partials[0].Observation.ClientOfferedPQC || partials[0].Observation.SNI != "mozilla.org" {
		t.Fatalf("expected 1 partial observation on 10s expiry, got %+v", partials)
	}
	if ext.ActiveFlows() != 0 {
		t.Errorf("expected 0 active flows after expiry")
	}

	// 5. Exceeding 16 KiB per-direction cap drops the flow cleanly.
	ext.ProcessPacket(RawPacket{Data: buildIPv4TCPFrame(LinkTypeRaw, localIP, remoteIP, 55004, 443, 1, chFF[:40]), LinkType: LinkTypeRaw, CapturedAt: now})
	bigChunk := make([]byte, MaxFlowDirBytes+100)
	ext.ProcessPacket(RawPacket{Data: buildIPv4TCPFrame(LinkTypeRaw, localIP, remoteIP, 55004, 443, 41, bigChunk), LinkType: LinkTypeRaw, CapturedAt: now})
	if ext.ActiveFlows() != 0 {
		t.Errorf("expected oversized flow to be discarded, ActiveFlows=%d", ext.ActiveFlows())
	}
}

func TestExtractorSSHAndQUICOutOfOrder(t *testing.T) {
	now := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
	localIP := [4]byte{192, 168, 1, 10}
	remoteIP := [4]byte{198, 51, 100, 20}

	ext := NewExtractor(ExtractorConfig{
		SSHPorts:  []uint16{22},
		QUICPorts: []uint16{443},
		LocalIPs:  map[netip.Addr]struct{}{netip.AddrFrom4(localIP): {}},
		Clock:     func() time.Time { return now },
	})

	// 1. SSH handshake with ML-KEM negotiated.
	cliSSH := buildTestSSHKEXINIT("SSH-2.0-OpenSSH_10.0", []string{"mlkem768x25519-sha256", "curve25519-sha256"})
	srvSSH := buildTestSSHKEXINIT("SSH-2.0-OpenSSH_10.0p2", []string{"curve25519-sha256", "mlkem768x25519-sha256"})
	ext.ProcessPacket(RawPacket{Data: buildIPv4TCPFrame(LinkTypeRaw, localIP, remoteIP, 56000, 22, 1, cliSSH), LinkType: LinkTypeRaw, CapturedAt: now})
	sshObs := ext.ProcessPacket(RawPacket{Data: buildIPv4TCPFrame(LinkTypeRaw, remoteIP, localIP, 22, 56000, 1, srvSSH), LinkType: LinkTypeRaw, CapturedAt: now})
	if sshObs == nil {
		t.Fatalf("expected SSH observation")
	}
	if sshObs.Observation.Protocol != "ssh" || sshObs.Observation.SelectedKEX != "mlkem768x25519-sha256" || !sshObs.Observation.ClientOfferedPQC {
		t.Errorf("unexpected SSH observation: %+v", sshObs.Observation)
	}

	// 2. QUIC Initial with ClientHello split across two packets arriving OUT OF ORDER + Server Initial.
	dcid := []byte{1, 2, 3, 4, 5, 6, 7, 8}
	scid := []byte{8, 7, 6, 5, 4, 3, 2, 1}
	chGo := loadHandshakeFixture(t, "clienthello_go.bin")
	shCFRec := loadHandshakeFixture(t, "serverhello_cloudflare.bin")
	// Unwrap TLS record header so QUIC CRYPTO carries raw handshake message.
	shRaw, _, err := handshake.UnwrapTLSHandshakeRecords(shCFRec)
	if err != nil {
		t.Fatal(err)
	}

	mid := len(chGo) / 2
	cf2, _ := handshake.BuildQUICCryptoFrame(uint64(mid), chGo[mid:])
	cf1, _ := handshake.BuildQUICCryptoFrame(0, chGo[:mid])
	cPkt2, _ := handshake.BuildQUICInitialPacket(dcid, dcid, scid, nil, 1, cf2, false, 1200)
	cPkt1, _ := handshake.BuildQUICInitialPacket(dcid, dcid, scid, nil, 0, cf1, false, 1200)

	scf, _ := handshake.BuildQUICCryptoFrame(0, shRaw)
	sPkt, _ := handshake.BuildQUICInitialPacket(dcid, scid, dcid, nil, 0, scf, true, 0)

	// Send packet 2 (offset mid) BEFORE packet 1 (offset 0).
	ext.ProcessPacket(RawPacket{Data: buildIPv4UDPFrame(LinkTypeRaw, localIP, remoteIP, 56001, 443, cPkt2), LinkType: LinkTypeRaw, CapturedAt: now})
	ext.ProcessPacket(RawPacket{Data: buildIPv4UDPFrame(LinkTypeRaw, localIP, remoteIP, 56001, 443, cPkt1), LinkType: LinkTypeRaw, CapturedAt: now})

	// Non-Initial QUIC short-header / 1-RTT packet must be ignored on fast path.
	shortHdr := buildIPv4UDPFrame(LinkTypeRaw, localIP, remoteIP, 56001, 443, []byte{0x43, 0x01, 0x02, 0x03, 0x04})
	if obs := ext.ProcessPacket(RawPacket{Data: shortHdr, LinkType: LinkTypeRaw, CapturedAt: now}); obs != nil {
		t.Fatalf("short-header QUIC packet must be discarded")
	}

	quicObs := ext.ProcessPacket(RawPacket{Data: buildIPv4UDPFrame(LinkTypeRaw, remoteIP, localIP, 443, 56001, sPkt), LinkType: LinkTypeRaw, CapturedAt: now})
	if quicObs == nil {
		t.Fatalf("expected QUIC observation after Server Initial")
	}
	if quicObs.Flow.Transport != model.TransportQUIC || quicObs.Observation.SelectedGroup != "X25519MLKEM768" || quicObs.Observation.SNI != "go.dev" {
		t.Errorf("unexpected QUIC observation: %+v", quicObs)
	}
}

func TestParseBPFBufferAndBuildBPFFilter(t *testing.T) {
	// Build two packed bpf_hdr records (odd lengths to exercise 4-byte BPF_WORDALIGN).
	var buf bytes.Buffer
	appendRec := func(sec, usec int32, payload []byte) {
		var hdr [20]byte
		binary.LittleEndian.PutUint32(hdr[0:4], uint32(sec))
		binary.LittleEndian.PutUint32(hdr[4:8], uint32(usec))
		binary.LittleEndian.PutUint32(hdr[8:12], uint32(len(payload)))
		binary.LittleEndian.PutUint32(hdr[12:16], uint32(len(payload)))
		binary.LittleEndian.PutUint16(hdr[16:18], 20)
		buf.Write(hdr[:])
		buf.Write(payload)
		pad := BPFWordAlign(20+len(payload)) - (20 + len(payload))
		buf.Write(make([]byte, pad))
	}
	appendRec(1700000000, 123000, []byte{1, 2, 3, 4, 5})
	appendRec(1700000001, 456000, []byte{9, 8, 7})

	var got [][]byte
	n := ParseBPFBuffer(buf.Bytes(), func(pkt []byte, ts time.Time) {
		got = append(got, append([]byte(nil), pkt...))
		if ts.Year() < 2023 {
			t.Errorf("unexpected timestamp %v", ts)
		}
	})
	if n != 2 || len(got) != 2 || !bytes.Equal(got[0], []byte{1, 2, 3, 4, 5}) || !bytes.Equal(got[1], []byte{9, 8, 7}) {
		t.Fatalf("ParseBPFBuffer = (n=%d, got=%v)", n, got)
	}

	// Validate BuildBPFFilter across all supported DLTs: every jump stays in bounds and ends in RET.
	for _, lt := range []LinkType{LinkTypeEthernet, LinkTypeNull, LinkTypeRaw} {
		insns := BuildBPFFilter(lt, []uint16{443, 22}, []uint16{443})
		if len(insns) < 4 {
			t.Fatalf("filter too short for lt=%d", lt)
		}
		for i, ins := range insns {
			class := ins.Code & 0x07
			if class == bpfJMP {
				if ins.Code == bpfJMP|bpfJA {
					dst := i + 1 + int(ins.K)
					if dst < 0 || dst >= len(insns) {
						t.Errorf("lt=%d ins %d JA out of bounds -> %d", lt, i, dst)
					}
				} else {
					jt := i + 1 + int(ins.Jt)
					jf := i + 1 + int(ins.Jf)
					if jt >= len(insns) || jf >= len(insns) {
						t.Errorf("lt=%d ins %d JEQ out of bounds -> jt=%d jf=%d len=%d", lt, i, jt, jf, len(insns))
					}
				}
			}
		}
		last := insns[len(insns)-1]
		if last.Code != bpfRET|bpfK {
			t.Errorf("lt=%d last instruction is not RET: 0x%x", lt, last.Code)
		}
	}
}

func TestManagerLifecycleAndPrivacyNoFilesOnDisk(t *testing.T) {
	// Guard 1: Verify model.Observation has zero []byte / payload fields (Task 6.6).
	obsType := reflect.TypeOf(model.Observation{})
	for i := 0; i < obsType.NumField(); i++ {
		f := obsType.Field(i)
		if f.Type.Kind() == reflect.Slice && f.Type.Elem().Kind() == reflect.Uint8 {
			t.Fatalf("model.Observation field %q has []byte type (must not store raw packet bytes)", f.Name)
		}
		lower := strings.ToLower(f.Name)
		if strings.Contains(lower, "payload") || strings.Contains(lower, "packet") || strings.Contains(lower, "raw") {
			t.Fatalf("model.Observation field %q looks like raw packet/payload data", f.Name)
		}
	}

	// Guard 2: Snapshot os.TempDir() and working directory before & after simulated capture.
	tmpDir := t.TempDir()
	t.Setenv("TMPDIR", tmpDir)
	wd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	wdBefore, err := listDirNames(wd)
	if err != nil {
		t.Fatal(err)
	}

	// Default Manager starts disabled without touching SourceFactory.
	factoryCalled := false
	mgrDisabled := NewManager(ManagerConfig{
		SourceFactory: func(_ ManagerConfig) ([]Source, error) {
			factoryCalled = true
			return nil, nil
		},
	})
	if mgrDisabled.Status().State != model.CaptureStateDesactivada || factoryCalled {
		t.Fatalf("NewManager must start desactivada without calling SourceFactory")
	}

	// Unavailable factory transitions to no-disponible with reason.
	mgrUnavail := NewManager(ManagerConfig{
		SourceFactory: func(_ ManagerConfig) ([]Source, error) {
			return nil, &UnavailableError{Reason: "sin permiso", Instructions: "setcap"}
		},
	})
	stUnavail := mgrUnavail.Start(context.Background())
	if stUnavail.State != model.CaptureStateNoDisponible || stUnavail.Reason != "sin permiso" {
		t.Fatalf("expected no-disponible status, got %+v", stUnavail)
	}

	// Active simulated capture emitting a real TLS handshake observation.
	localIP := [4]byte{192, 168, 1, 10}
	remoteIP := [4]byte{1, 1, 1, 1}
	ch := loadHandshakeFixture(t, "clienthello_firefox.bin")
	sh := loadHandshakeFixture(t, "serverhello_cloudflare.bin")
	src := newMemorySource("en0", LinkTypeRaw, []RawPacket{
		{Data: buildIPv4TCPFrame(LinkTypeRaw, localIP, remoteIP, 57000, 443, 1, ch), LinkType: LinkTypeRaw, Direction: DirOutgoing, CapturedAt: time.Now()},
		{Data: buildIPv4TCPFrame(LinkTypeRaw, remoteIP, localIP, 443, 57000, 1, sh), LinkType: LinkTypeRaw, Direction: DirIncoming, CapturedAt: time.Now()},
	})

	mgr := NewManager(ManagerConfig{
		TLSPorts: []uint16{443},
		SourceFactory: func(_ ManagerConfig) ([]Source, error) {
			return []Source{src}, nil
		},
	})
	st := mgr.Start(context.Background())
	if st.State != model.CaptureStateActiva || len(st.Interfaces) != 1 || st.Interfaces[0] != "en0" {
		t.Fatalf("expected activa on en0, got %+v", st)
	}

	select {
	case got := <-mgr.Observations():
		if got.Observation.SelectedGroup != "X25519MLKEM768" || got.Observation.SNI != "mozilla.org" {
			t.Errorf("unexpected observation: %+v", got)
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("timed out waiting for captured observation")
	}

	stStop := mgr.Stop()
	if stStop.State != model.CaptureStateDesactivada {
		t.Errorf("Stop() state = %q, want desactivada", stStop.State)
	}

	// Verify zero files created in TMPDIR or working directory.
	tmpEntries, err := listDirNames(tmpDir)
	if err != nil {
		t.Fatal(err)
	}
	if len(tmpEntries) != 0 {
		t.Errorf("capture created files in temp dir: %v", tmpEntries)
	}
	wdAfter, err := listDirNames(wd)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(wdBefore, wdAfter) {
		t.Errorf("capture modified working directory files: before=%v after=%v", wdBefore, wdAfter)
	}
}

func TestManagerCPUWarningAboveThreshold(t *testing.T) {
	mgr := NewManager(ManagerConfig{
		CPUWarningPktRate: 10,
		SourceFactory: func(_ ManagerConfig) ([]Source, error) {
			return []Source{newMemorySource("en0", LinkTypeRaw, nil)}, nil
		},
	})
	mgr.Start(context.Background())
	defer mgr.Stop()

	// Simulate packet rate above threshold and check CPUWarning flips true.
	mgr.updateMetrics(12000, 0, true, "tráfico elevado")
	st := mgr.Status()
	if !st.CPUWarning || st.PacketsPerSec != 12000 || st.CPUWarningMsg == "" {
		t.Errorf("expected CPUWarning=true at 12000 pkt/s, got %+v", st)
	}
}


func listDirNames(dir string) ([]string, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	names := make([]string, 0, len(entries))
	for _, e := range entries {
		names = append(names, e.Name())
	}
	return names, nil
}
