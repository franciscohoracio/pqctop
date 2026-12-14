package capture

import (
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// These fuzzers cover the capture path that parses untrusted frames from the network before
// they reach the handshake parsers: L2/L3/L4 decoding, BPF read buffers, TCP reassembly, and
// the stateful Extractor. Run e.g.: go test -fuzz=FuzzExtractorProcessPacket ./internal/capture

func FuzzParsePacket(f *testing.F) {
	local, remote := [4]byte{10, 0, 0, 2}, [4]byte{10, 0, 0, 9}
	for _, lt := range []LinkType{LinkTypeEthernet, LinkTypeNull, LinkTypeRaw} {
		f.Add(uint8(lt), buildIPv4TCPFrame(lt, local, remote, 50000, 443, 1, []byte{0x16, 0x03, 0x01}))
		f.Add(uint8(lt), buildIPv4UDPFrame(lt, local, remote, 50000, 443, []byte{0xc3, 0, 0, 0, 1}))
		f.Add(uint8(lt), buildIPv6UDPFrame(lt, 50000, 443, []byte{0xc3, 0, 0, 0, 1}))
	}
	f.Add(uint8(LinkTypeNull), []byte{0xff, 0xff, 0xff, 0xff})
	f.Fuzz(func(t *testing.T, lt uint8, data []byte) {
		pkt, ok := ParsePacket(data, LinkType(lt))
		if ok && len(pkt.Payload) > len(data) {
			t.Fatalf("payload (%d) longer than frame (%d)", len(pkt.Payload), len(data))
		}
	})
}

func FuzzParseBPFBuffer(f *testing.F) {
	rec := make([]byte, 20+5)
	binary.LittleEndian.PutUint32(rec[8:12], 5)
	binary.LittleEndian.PutUint32(rec[12:16], 5)
	binary.LittleEndian.PutUint16(rec[16:18], 20)
	f.Add(rec)
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, buf []byte) {
		ParseBPFBuffer(buf, func(pkt []byte, _ time.Time) {
			if len(pkt) > len(buf) {
				t.Fatalf("record (%d) longer than buffer (%d)", len(pkt), len(buf))
			}
		})
	})
}

func FuzzTCPStreamBufAdd(f *testing.F) {
	f.Add(uint32(1000), uint32(1000+0x80000000), []byte{1, 2, 3}, []byte{4})
	f.Add(uint32(0xfffffff0), uint32(0x10), []byte{1, 2, 3}, []byte{4, 5})
	f.Add(uint32(5000), uint32(4990), []byte{1}, []byte{2, 3, 4})
	f.Fuzz(func(t *testing.T, seq1, seq2 uint32, p1, p2 []byte) {
		var b tcpStreamBuf
		b.Add(seq1, p1)
		b.Add(seq2, p2)
		b.Add(seq1+uint32(len(p1)), p2)
		if len(b.buf) > MaxFlowDirBytes {
			t.Fatalf("buffer grew to %d bytes (cap %d)", len(b.buf), MaxFlowDirBytes)
		}
		if c := b.Contiguous(); len(c) > len(b.buf) {
			t.Fatalf("contiguous view (%d) exceeds buffer (%d)", len(c), len(b.buf))
		}
	})
}

// FuzzExtractorProcessPacket feeds two arbitrary TCP segments and one UDP datagram on the same
// 4-tuple through the stateful extractor, seeded with real handshake fixtures.
func FuzzExtractorProcessPacket(f *testing.F) {
	read := func(name string) []byte {
		b, _ := os.ReadFile(filepath.Join("..", "handshake", "testdata", name))
		return b
	}
	ch, sh := read("clienthello_firefox.bin"), read("serverhello_cloudflare.bin")
	qi := read("quic_rfc9001_client_initial.bin")
	f.Add(uint32(1), ch, uint32(1), sh, qi)
	f.Add(uint32(1), []byte("SSH-2.0-OpenSSH_9.9\r\n"), uint32(1), []byte("SSH-2.0-x\r\n"), []byte{0xc3})
	f.Add(uint32(7), []byte{0x16, 0x03, 0x01}, uint32(7+0x80000000), []byte{0xff}, []byte{})

	local, remote := [4]byte{10, 0, 0, 2}, [4]byte{10, 0, 0, 9}
	f.Fuzz(func(t *testing.T, seqC uint32, cli []byte, seqS uint32, srv []byte, udp []byte) {
		ext := NewExtractor(ExtractorConfig{MaxFlows: 16})
		for _, port := range []uint16{443, 22} {
			out := buildIPv4TCPFrame(LinkTypeRaw, local, remote, 50000, port, seqC, cli)
			in := buildIPv4TCPFrame(LinkTypeRaw, remote, local, port, 50000, seqS, srv)
			ext.ProcessPacket(RawPacket{Data: out, LinkType: LinkTypeRaw, Direction: DirOutgoing})
			ext.ProcessPacket(RawPacket{Data: in, LinkType: LinkTypeRaw, Direction: DirIncoming})
			ext.ProcessPacket(RawPacket{Data: out, LinkType: LinkTypeRaw, Direction: DirOutgoing})
		}
		if len(udp) > 0 && len(udp) < 1400 {
			d := buildIPv4UDPFrame(LinkTypeRaw, local, remote, 50000, 443, udp)
			ext.ProcessPacket(RawPacket{Data: d, LinkType: LinkTypeRaw, Direction: DirOutgoing})
		}
		ext.Expire(time.Now().Add(time.Hour))
		if ext.ActiveFlows() != 0 || ext.order.Len() != 0 {
			t.Fatalf("flows leaked after Expire: %d/%d", ext.ActiveFlows(), ext.order.Len())
		}
	})
}

func FuzzParseDNS(f *testing.F) {
	f.Add(newDNSMessage(0x1234, false, 0, 0).question("www.google.com", dnsTypeA).buf)
	f.Add(newDNSMessage(0x1234, true, 0, 2).question("www.google.com", dnsTypeA).
		cname("www.google.com", "forcesafesearch.google.com").
		a("forcesafesearch.google.com", "216.239.38.120").buf)
	f.Add(newDNSMessage(1, true, 0, 1).question("v6.example.org", dnsTypeAAAA).a("v6.example.org", "2001:db8::1").buf)
	f.Add(newDNSMessage(1, true, 3, 0).question("nope.example.org", dnsTypeA).buf)
	f.Add([]byte{0, 1, 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0, 0xc0, 12})
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, msg []byte) {
		m, ok := parseDNSMessage(msg)
		if !ok {
			return
		}
		if len(m.QName) > dnsMaxNameWireLen {
			t.Fatalf("qname longer than %d octets: %d", dnsMaxNameWireLen, len(m.QName))
		}
		if len(m.Addrs) > dnsMaxAnswerRecords {
			t.Fatalf("more addresses (%d) than the record limit", len(m.Addrs))
		}
		if !m.Response && len(m.Addrs) > 0 {
			t.Fatalf("query yielded addresses")
		}
		if _, ok := dnsPayload(msg, true); ok && len(msg) < 2 {
			t.Fatalf("TCP framing accepted a %d-byte segment", len(msg))
		}
	})
}
