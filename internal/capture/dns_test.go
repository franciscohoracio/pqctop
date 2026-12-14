package capture

import (
	"encoding/binary"
	"net/netip"
	"strings"
	"testing"
)

// dnsBuilder assembles DNS messages for tests, without compression unless written by hand.
type dnsBuilder struct {
	buf []byte
}

func newDNSMessage(id uint16, response bool, rcode uint8, anCount uint16) *dnsBuilder {
	var flags uint16 = 0x0100 // RD
	if response {
		flags |= 0x8000 | 0x0080 // QR, RA
	}
	flags |= uint16(rcode & 0x0f)
	b := &dnsBuilder{buf: make([]byte, 12)}
	binary.BigEndian.PutUint16(b.buf[0:], id)
	binary.BigEndian.PutUint16(b.buf[2:], flags)
	binary.BigEndian.PutUint16(b.buf[4:], 1)
	binary.BigEndian.PutUint16(b.buf[6:], anCount)
	return b
}

func (b *dnsBuilder) name(n string) *dnsBuilder {
	for _, label := range strings.Split(strings.TrimSuffix(n, "."), ".") {
		if label == "" {
			continue
		}
		b.buf = append(b.buf, byte(len(label)))
		b.buf = append(b.buf, label...)
	}
	b.buf = append(b.buf, 0)
	return b
}

func (b *dnsBuilder) u16(v uint16) *dnsBuilder {
	b.buf = binary.BigEndian.AppendUint16(b.buf, v)
	return b
}

func (b *dnsBuilder) question(n string, qtype uint16) *dnsBuilder {
	return b.name(n).u16(qtype).u16(dnsClassIN)
}

func (b *dnsBuilder) rr(owner string, rtype uint16, rdata []byte) *dnsBuilder {
	b.name(owner).u16(rtype).u16(dnsClassIN)
	b.buf = binary.BigEndian.AppendUint32(b.buf, 300)
	b.u16(uint16(len(rdata)))
	b.buf = append(b.buf, rdata...)
	return b
}

func (b *dnsBuilder) a(owner, ip string) *dnsBuilder {
	addr := netip.MustParseAddr(ip)
	if addr.Is4() {
		v := addr.As4()
		return b.rr(owner, dnsTypeA, v[:])
	}
	v := addr.As16()
	return b.rr(owner, dnsTypeAAAA, v[:])
}

func (b *dnsBuilder) cname(owner, target string) *dnsBuilder {
	return b.rr(owner, dnsTypeCNAME, (&dnsBuilder{}).name(target).buf)
}

func addrStrings(as []netip.Addr) []string {
	out := make([]string, 0, len(as))
	for _, a := range as {
		out = append(out, a.String())
	}
	return out
}

func TestParseDNSMessage(t *testing.T) {
	tests := []struct {
		name      string
		msg       []byte
		wantOK    bool
		wantResp  bool
		wantRCode uint8
		wantQName string
		wantAddrs []string
	}{
		{
			name:      "query",
			msg:       newDNSMessage(0x1234, false, 0, 0).question("WWW.Google.com.", dnsTypeA).buf,
			wantOK:    true,
			wantQName: "www.google.com",
		},
		{
			name: "response with CNAME chain",
			msg: newDNSMessage(0x1234, true, 0, 2).question("www.google.com", dnsTypeA).
				cname("www.google.com", "forcesafesearch.google.com").
				a("forcesafesearch.google.com", "216.239.38.120").buf,
			wantOK: true, wantResp: true, wantQName: "www.google.com",
			wantAddrs: []string{"216.239.38.120"},
		},
		{
			name: "AAAA response",
			msg: newDNSMessage(1, true, 0, 1).question("ipv6.example.org", dnsTypeAAAA).
				a("ipv6.example.org", "2607:f8b0::200a").buf,
			wantOK: true, wantResp: true, wantQName: "ipv6.example.org",
			wantAddrs: []string{"2607:f8b0::200a"},
		},
		{
			name: "address outside the chain is ignored",
			msg: newDNSMessage(1, true, 0, 2).question("a.example.org", dnsTypeA).
				a("a.example.org", "192.0.2.1").
				a("b.example.net", "192.0.2.66").buf,
			wantOK: true, wantResp: true, wantQName: "a.example.org",
			wantAddrs: []string{"192.0.2.1"},
		},
		{
			name:   "NXDOMAIN carries no addresses",
			msg:    newDNSMessage(1, true, 3, 0).question("nope.example.org", dnsTypeA).buf,
			wantOK: true, wantResp: true, wantRCode: 3, wantQName: "nope.example.org",
		},
		{
			name:   "non A/AAAA question is unsupported",
			msg:    newDNSMessage(1, false, 0, 0).question("example.org", 65).buf,
			wantOK: false,
		},
		{
			name:   "truncated header",
			msg:    []byte{0x12, 0x34, 0x81},
			wantOK: false,
		},
		{
			name: "truncated answer rdata",
			msg: func() []byte {
				m := newDNSMessage(1, true, 0, 1).question("a.example.org", dnsTypeA).a("a.example.org", "192.0.2.1").buf
				return m[:len(m)-2]
			}(),
			wantOK: false,
		},
		{
			name: "too many answer records",
			msg: func() []byte {
				b := newDNSMessage(1, true, 0, dnsMaxAnswerRecords+1).question("a.example.org", dnsTypeA)
				for i := 0; i <= dnsMaxAnswerRecords; i++ {
					b.a("a.example.org", "192.0.2.1")
				}
				return b.buf
			}(),
			wantOK: false,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m, ok := parseDNSMessage(tt.msg)
			if ok != tt.wantOK {
				t.Fatalf("ok = %v, want %v (msg %+v)", ok, tt.wantOK, m)
			}
			if !ok {
				return
			}
			if m.Response != tt.wantResp || m.RCode != tt.wantRCode || m.QName != tt.wantQName {
				t.Errorf("got resp=%v rcode=%d qname=%q", m.Response, m.RCode, m.QName)
			}
			if got := strings.Join(addrStrings(m.Addrs), ","); got != strings.Join(tt.wantAddrs, ",") {
				t.Errorf("addrs = %q, want %q", got, strings.Join(tt.wantAddrs, ","))
			}
		})
	}
}

func TestReadDNSNameCompressionAndLimits(t *testing.T) {
	// Backward pointer: question name at 12, answer owner is a pointer to it.
	b := newDNSMessage(1, true, 0, 1).question("a.example.org", dnsTypeA)
	b.buf = append(b.buf, 0xc0, 12) // owner -> offset 12
	b.u16(dnsTypeA).u16(dnsClassIN)
	b.buf = binary.BigEndian.AppendUint32(b.buf, 60)
	b.u16(4)
	b.buf = append(b.buf, 192, 0, 2, 7)
	m, ok := parseDNSMessage(b.buf)
	if !ok || len(m.Addrs) != 1 || m.Addrs[0].String() != "192.0.2.7" {
		t.Fatalf("compressed owner: ok=%v m=%+v", ok, m)
	}

	// Pointer to itself (loop).
	self := []byte{0, 0, 0xc0, 2}
	if _, _, ok := readDNSName(self, 2); ok {
		t.Errorf("self-referencing pointer accepted")
	}
	// Forward pointer.
	fwd := []byte{0xc0, 3, 0, 1, 'a', 0}
	if _, _, ok := readDNSName(fwd, 0); ok {
		t.Errorf("forward pointer accepted")
	}
	// Reserved label type 0x40.
	if _, _, ok := readDNSName([]byte{0x41, 'a', 0}, 0); ok {
		t.Errorf("extended label type accepted")
	}
	// Name longer than 255 octets: five 63-octet labels = 5*64+1 = 321.
	long := &dnsBuilder{}
	long.name(strings.Repeat(strings.Repeat("a", 63)+".", 5))
	if _, _, ok := readDNSName(long.buf, 0); ok {
		t.Errorf("name over 255 octets accepted")
	}
	// Pointer chain longer than the hop limit: each name is one pointer to the previous one.
	chain := []byte{1, 'a', 0}
	prev := 0
	for i := 0; i <= dnsMaxPointerHops+1; i++ {
		at := len(chain)
		chain = append(chain, 0xc0|byte(prev>>8), byte(prev))
		prev = at
	}
	if _, _, ok := readDNSName(chain, prev); ok {
		t.Errorf("pointer chain over the hop limit accepted")
	}
}

func TestDNSPayloadTCP(t *testing.T) {
	msg := newDNSMessage(7, true, 0, 1).question("a.example.org", dnsTypeA).a("a.example.org", "192.0.2.1").buf
	framed := binary.BigEndian.AppendUint16(nil, uint16(len(msg)))
	framed = append(framed, msg...)

	got, ok := dnsPayload(framed, true)
	if !ok || len(got) != len(msg) {
		t.Fatalf("complete TCP message rejected")
	}
	if _, ok := dnsPayload(framed[:len(framed)-5], true); ok {
		t.Errorf("TCP message split across segments accepted")
	}
	if _, ok := dnsPayload(append(framed, 0), true); ok {
		t.Errorf("TCP segment with trailing bytes accepted")
	}
	if got, ok := dnsPayload(msg, false); !ok || len(got) != len(msg) {
		t.Errorf("UDP payload not passed through")
	}
}
