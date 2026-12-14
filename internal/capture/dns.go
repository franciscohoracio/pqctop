package capture

import (
	"encoding/binary"
	"net/netip"
	"strings"
)

// DNS parsing limits. Every packet comes from the network and may be crafted, so the parser
// bounds everything it walks and never allocates in proportion to a length read from the
// packet.
const (
	dnsPort = 53

	dnsHeaderLen        = 12
	dnsMaxNameWireLen   = 255 // RFC 1035 §3.1: total octets of a name, length bytes included
	dnsMaxPointerHops   = 16
	dnsMaxAnswerRecords = 64
	dnsMaxCNAMEChain    = 16

	dnsTypeA     = 1
	dnsTypeCNAME = 5
	dnsTypeAAAA  = 28
	dnsClassIN   = 1
)

// dnsMessage holds the few fields pqc-monitor extracts from a DNS message: the header
// identifier and status, the single question, and (for responses) the A/AAAA addresses that
// belong to the CNAME chain starting at the question name. Nothing else is kept.
type dnsMessage struct {
	ID       uint16
	Response bool
	RCode    uint8
	QName    string // lowercase, no trailing dot
	QType    uint16
	Addrs    []netip.Addr
}

// dnsPayload returns the DNS message carried by a UDP datagram or by a single TCP segment.
// Over TCP the message is prefixed by its 2-byte length; only a segment holding exactly one
// complete message is accepted (no reassembly across segments).
func dnsPayload(payload []byte, tcp bool) ([]byte, bool) {
	if !tcp {
		return payload, true
	}
	if len(payload) < 2 {
		return nil, false
	}
	n := int(binary.BigEndian.Uint16(payload[:2]))
	if n == 0 || len(payload) != 2+n {
		return nil, false
	}
	return payload[2:], true
}

// parseDNSMessage decodes the header and the single A/AAAA question of msg. For responses it
// also walks the answer section, keeping only CNAME, A and AAAA records of class IN, and
// returns the addresses reachable from the question name through the CNAME chain. It returns
// ok=false for anything malformed, unsupported or outside the limits above.
func parseDNSMessage(msg []byte) (dnsMessage, bool) {
	if len(msg) < dnsHeaderLen {
		return dnsMessage{}, false
	}
	id := binary.BigEndian.Uint16(msg[0:2])
	flags := binary.BigEndian.Uint16(msg[2:4])
	qdCount := binary.BigEndian.Uint16(msg[4:6])
	anCount := binary.BigEndian.Uint16(msg[6:8])

	if opcode := (flags >> 11) & 0x0f; opcode != 0 { // standard query only
		return dnsMessage{}, false
	}
	if qdCount != 1 {
		return dnsMessage{}, false
	}

	m := dnsMessage{
		ID:       id,
		Response: flags&0x8000 != 0,
		RCode:    uint8(flags & 0x000f),
	}

	qname, off, ok := readDNSName(msg, dnsHeaderLen)
	if !ok || qname == "" || off+4 > len(msg) {
		return dnsMessage{}, false
	}
	qtype := binary.BigEndian.Uint16(msg[off : off+2])
	qclass := binary.BigEndian.Uint16(msg[off+2 : off+4])
	off += 4
	if qclass != dnsClassIN || (qtype != dnsTypeA && qtype != dnsTypeAAAA) {
		return dnsMessage{}, false
	}
	m.QName = qname
	m.QType = qtype

	if !m.Response || m.RCode != 0 || anCount == 0 {
		return m, true
	}
	if anCount > dnsMaxAnswerRecords {
		return dnsMessage{}, false
	}

	type addrRecord struct {
		owner string
		addr  netip.Addr
	}
	var (
		cnames  = make(map[string]string, 4)
		records []addrRecord
	)
	for i := 0; i < int(anCount); i++ {
		owner, next, ok := readDNSName(msg, off)
		if !ok || next+10 > len(msg) {
			return dnsMessage{}, false
		}
		rtype := binary.BigEndian.Uint16(msg[next : next+2])
		rclass := binary.BigEndian.Uint16(msg[next+2 : next+4])
		rdLen := int(binary.BigEndian.Uint16(msg[next+8 : next+10]))
		rdStart := next + 10
		rdEnd := rdStart + rdLen
		if rdEnd > len(msg) {
			return dnsMessage{}, false
		}
		off = rdEnd
		if rclass != dnsClassIN {
			continue
		}
		switch rtype {
		case dnsTypeA:
			if rdLen != 4 {
				return dnsMessage{}, false
			}
			records = append(records, addrRecord{owner, netip.AddrFrom4([4]byte(msg[rdStart:rdEnd]))})
		case dnsTypeAAAA:
			if rdLen != 16 {
				return dnsMessage{}, false
			}
			records = append(records, addrRecord{owner, netip.AddrFrom16([16]byte(msg[rdStart:rdEnd]))})
		case dnsTypeCNAME:
			target, end, ok := readDNSName(msg, rdStart)
			if !ok || end != rdEnd {
				return dnsMessage{}, false
			}
			if _, dup := cnames[owner]; !dup {
				cnames[owner] = target
			}
		}
	}

	// Names reachable from the question through the CNAME chain; addresses owned by any
	// other name (e.g. records stuffed into the answer section) are ignored.
	chain := map[string]struct{}{qname: {}}
	for cur, hops := qname, 0; hops < dnsMaxCNAMEChain; hops++ {
		target, ok := cnames[cur]
		if !ok {
			break
		}
		if _, seen := chain[target]; seen {
			break
		}
		chain[target] = struct{}{}
		cur = target
	}

	seen := make(map[netip.Addr]struct{}, len(records))
	for _, r := range records {
		if _, inChain := chain[r.owner]; !inChain {
			continue
		}
		a := r.addr.Unmap()
		if _, dup := seen[a]; dup {
			continue
		}
		seen[a] = struct{}{}
		m.Addrs = append(m.Addrs, a)
	}
	return m, true
}

// readDNSName decodes the (possibly compressed) domain name starting at off and returns it in
// lowercase without the trailing dot, together with the offset just past the name in the
// original position. Compression pointers must point strictly backwards, at most
// dnsMaxPointerHops are followed, and the decoded name may not exceed dnsMaxNameWireLen
// octets, so crafted loops or oversized names are rejected.
func readDNSName(msg []byte, off int) (string, int, bool) {
	var (
		b       strings.Builder
		wireLen = 1 // terminating root label
		hops    int
		end     = -1 // offset after the name in its original position
		pos     = off
	)
	for {
		if pos >= len(msg) {
			return "", 0, false
		}
		l := int(msg[pos])
		switch l & 0xc0 {
		case 0x00:
			if l == 0 {
				if end < 0 {
					end = pos + 1
				}
				return b.String(), end, true
			}
			if pos+1+l > len(msg) {
				return "", 0, false
			}
			wireLen += 1 + l
			if wireLen > dnsMaxNameWireLen {
				return "", 0, false
			}
			if b.Len() > 0 {
				b.WriteByte('.')
			}
			for _, c := range msg[pos+1 : pos+1+l] {
				if c >= 'A' && c <= 'Z' {
					c += 'a' - 'A'
				}
				b.WriteByte(c)
			}
			pos += 1 + l
		case 0xc0:
			if pos+1 >= len(msg) {
				return "", 0, false
			}
			target := int(binary.BigEndian.Uint16(msg[pos:pos+2]) & 0x3fff)
			if target >= pos { // only backward pointers: forbids self-references and loops
				return "", 0, false
			}
			hops++
			if hops > dnsMaxPointerHops {
				return "", 0, false
			}
			if end < 0 {
				end = pos + 2
			}
			pos = target
		default: // 0x40 / 0x80: extended or reserved label types
			return "", 0, false
		}
	}
}
