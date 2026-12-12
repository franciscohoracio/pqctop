package capture

import (
	"encoding/binary"
	"net/netip"
	"time"
)

// LinkType identifies the L2 framing of a captured packet.
type LinkType int

const (
	LinkTypeUnknown  LinkType = -1
	LinkTypeNull     LinkType = 0   // BSD loopback / macOS utun (4-byte host-order AF)
	LinkTypeEthernet LinkType = 1   // DLT_EN10MB
	LinkTypeRaw      LinkType = 12  // DLT_RAW (raw IPv4/IPv6, Linux AF_PACKET SOCK_DGRAM)
	LinkTypeRawDLT   LinkType = 101 // DLT_RAW (libpcap standard value)
)

// PacketDirection indicates whether the packet was sent or received by the local host.
type PacketDirection int

const (
	DirUnknown  PacketDirection = 0
	DirOutgoing PacketDirection = 1
	DirIncoming PacketDirection = -1
)

// RawPacket is a single packet frame yielded by a capture Source.
type RawPacket struct {
	Data       []byte
	LinkType   LinkType
	CapturedAt time.Time
	Interface  string
	Direction  PacketDirection
}

// ParsedPacket contains only L3/L4 header metadata and a slice view of the L4 payload.
type ParsedPacket struct {
	Proto    uint8 // 6 = TCP, 17 = UDP
	SrcIP    netip.Addr
	DstIP    netip.Addr
	SrcPort  uint16
	DstPort  uint16
	TCPSeq   uint32
	TCPFlags uint8
	Payload  []byte
}

const (
	ipProtoTCP = 6
	ipProtoUDP = 17
)

// ParsePacket decodes L2 (Ethernet, BSD NULL/LOOP, or RAW IP) -> L3 (IPv4/IPv6) -> L4 (TCP/UDP).
// Returns ok=false for non-IP, non-TCP/UDP, truncated, or malformed packets without allocating.
func ParsePacket(data []byte, lt LinkType) (ParsedPacket, bool) {
	ipData, ok := stripL2(data, lt)
	if !ok || len(ipData) < 20 {
		return ParsedPacket{}, false
	}

	version := ipData[0] >> 4
	var proto uint8
	var srcIP, dstIP netip.Addr
	var l4 []byte

	switch version {
	case 4:
		ihl := int(ipData[0]&0x0f) * 4
		if ihl < 20 || len(ipData) < ihl {
			return ParsedPacket{}, false
		}
		totalLen := int(binary.BigEndian.Uint16(ipData[2:4]))
		if totalLen >= ihl && totalLen < len(ipData) {
			ipData = ipData[:totalLen]
		}
		// Ignore fragmented IPv4 packets (MF flag or non-zero fragment offset).
		frag := binary.BigEndian.Uint16(ipData[6:8])
		if frag&0x3fff != 0 {
			return ParsedPacket{}, false
		}
		proto = ipData[9]
		srcIP = netip.AddrFrom4([4]byte(ipData[12:16]))
		dstIP = netip.AddrFrom4([4]byte(ipData[16:20]))
		l4 = ipData[ihl:]

	case 6:
		if len(ipData) < 40 {
			return ParsedPacket{}, false
		}
		payLen := int(binary.BigEndian.Uint16(ipData[4:6]))
		if 40+payLen <= len(ipData) {
			ipData = ipData[:40+payLen]
		}
		proto = ipData[6]
		srcIP = netip.AddrFrom16([16]byte(ipData[8:24])).Unmap()
		dstIP = netip.AddrFrom16([16]byte(ipData[24:40])).Unmap()
		l4 = ipData[40:]

		// Skip common IPv6 extension headers (Hop-by-Hop, Routing, Destination Options).
		for hops := 0; hops < 4; hops++ {
			switch proto {
			case 0, 43, 60:
				if len(l4) < 8 {
					return ParsedPacket{}, false
				}
				extLen := (int(l4[1]) + 1) * 8
				if len(l4) < extLen {
					return ParsedPacket{}, false
				}
				proto = l4[0]
				l4 = l4[extLen:]
			default:
				hops = 4
			}
		}

	default:
		return ParsedPacket{}, false
	}

	switch proto {
	case ipProtoTCP:
		if len(l4) < 20 {
			return ParsedPacket{}, false
		}
		dataOff := int(l4[12]>>4) * 4
		if dataOff < 20 || len(l4) < dataOff {
			return ParsedPacket{}, false
		}
		return ParsedPacket{
			Proto:    ipProtoTCP,
			SrcIP:    srcIP,
			DstIP:    dstIP,
			SrcPort:  binary.BigEndian.Uint16(l4[0:2]),
			DstPort:  binary.BigEndian.Uint16(l4[2:4]),
			TCPSeq:   binary.BigEndian.Uint32(l4[4:8]),
			TCPFlags: l4[13],
			Payload:  l4[dataOff:],
		}, true

	case ipProtoUDP:
		if len(l4) < 8 {
			return ParsedPacket{}, false
		}
		udpLen := int(binary.BigEndian.Uint16(l4[4:6]))
		if udpLen < 8 {
			return ParsedPacket{}, false
		}
		if udpLen > len(l4) {
			udpLen = len(l4)
		}
		return ParsedPacket{
			Proto:   ipProtoUDP,
			SrcIP:   srcIP,
			DstIP:   dstIP,
			SrcPort: binary.BigEndian.Uint16(l4[0:2]),
			DstPort: binary.BigEndian.Uint16(l4[2:4]),
			Payload: l4[8:udpLen],
		}, true

	default:
		return ParsedPacket{}, false
	}
}

func stripL2(data []byte, lt LinkType) ([]byte, bool) {
	switch lt {
	case LinkTypeRaw, LinkTypeRawDLT:
		return data, true

	case LinkTypeNull:
		// 4-byte AF header plus at least one byte of IP header (read below for the
		// version-nibble fallback).
		if len(data) < 5 {
			return nil, false
		}
		// BSD DLT_NULL carries a 4-byte host-order AF value (AF_INET=2, AF_INET6=24/28/30).
		af := binary.LittleEndian.Uint32(data[:4])
		if af == 0 {
			af = binary.BigEndian.Uint32(data[:4])
		}
		if af != 2 && af != 10 && af != 24 && af != 28 && af != 30 {
			// Some utun frames have raw IP without AF or unknown AF; fallback check IP nibble.
			v := data[4] >> 4
			if v != 4 && v != 6 {
				return nil, false
			}
		}
		return data[4:], true

	case LinkTypeEthernet:
		if len(data) < 14 {
			return nil, false
		}
		etherType := binary.BigEndian.Uint16(data[12:14])
		off := 14
		// Handle single 802.1Q VLAN tag.
		if etherType == 0x8100 || etherType == 0x88a8 {
			if len(data) < 18 {
				return nil, false
			}
			etherType = binary.BigEndian.Uint16(data[16:18])
			off = 18
		}
		if etherType != 0x0800 && etherType != 0x86dd {
			return nil, false
		}
		return data[off:], true

	default:
		return nil, false
	}
}
