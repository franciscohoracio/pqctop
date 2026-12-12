package capture

import "sort"

// Classic BPF instruction compatible with unix.BpfInsn (macOS) and unix.SockFilter (Linux).
type BPFInstruction struct {
	Code uint16
	Jt   uint8
	Jf   uint8
	K    uint32
}

const (
	bpfLD   = 0x00
	bpfLDX  = 0x01
	bpfALU  = 0x04
	bpfJMP  = 0x05
	bpfRET  = 0x06

	bpfW   = 0x00
	bpfH   = 0x08
	bpfB   = 0x10
	bpfABS = 0x20
	bpfIND = 0x40
	bpfMSH = 0xa0

	bpfAND = 0x50
	bpfJEQ = 0x10
	bpfJA  = 0x00
	bpfK   = 0x00
)

const bpfSnapLen = 65535

// BuildBPFFilter generates a classic BPF program matching:
//   - TCP packets to/from tcpPorts (TLS + SSH)
//   - UDP packets to/from quicPorts whose first UDP payload byte is a QUIC v1 Initial
//     long header (udp[8] & 0xf0 == 0xc0)
//
// It handles IPv4 and IPv6 across DLT_EN10MB (Ethernet), DLT_NULL (BSD/utun), and DLT_RAW (L3).
func BuildBPFFilter(lt LinkType, tcpPorts, quicPorts []uint16) []BPFInstruction {
	tcp := uniqueSortedPorts(tcpPorts)
	quic := uniqueSortedPorts(quicPorts)

	var l2Off uint32
	switch lt {
	case LinkTypeEthernet:
		l2Off = 14
	case LinkTypeNull:
		l2Off = 4
	case LinkTypeRaw, LinkTypeRawDLT:
		l2Off = 0
	default:
		// Unknown DLT: accept all and let userspace parser handle it.
		return []BPFInstruction{{Code: bpfRET | bpfK, K: bpfSnapLen}}
	}

	// Build using symbolic labels resolved into forward relative jumps.
	type rawOp struct {
		code  uint16
		k     uint32
		jtLbl string
		jfLbl string
		jaLbl string
	}
	var ops []rawOp
	labels := make(map[string]int)

	label := func(name string) {
		labels[name] = len(ops)
	}
	emit := func(code uint16, k uint32) {
		ops = append(ops, rawOp{code: code, k: k})
	}
	jeq := func(k uint32, jt, jf string) {
		ops = append(ops, rawOp{code: bpfJMP | bpfJEQ | bpfK, k: k, jtLbl: jt, jfLbl: jf})
	}
	ja := func(dst string) {
		ops = append(ops, rawOp{code: bpfJMP | bpfJA, jaLbl: dst})
	}

	// L2 / IP version dispatch.
	if lt == LinkTypeEthernet {
		emit(bpfLD|bpfH|bpfABS, 12) // EtherType
		jeq(0x0800, "ipv4", "")
		jeq(0x86dd, "ipv6", "")
		jeq(0x8100, "accept", "reject") // VLAN tagged -> userspace fast path
	} else {
		emit(bpfLD|bpfB|bpfABS, l2Off)
		emit(bpfALU|bpfAND|bpfK, 0xf0)
		jeq(0x40, "ipv4", "")
		jeq(0x60, "ipv6", "reject")
	}

	// IPv4 branch
	label("ipv4")
	// Reject non-zero fragment offset (frag & 0x1fff != 0)
	emit(bpfLD|bpfH|bpfABS, l2Off+6)
	emit(bpfALU|bpfAND|bpfK, 0x1fff)
	jeq(0, "", "reject")
	// Protocol byte at l2Off + 9
	emit(bpfLD|bpfB|bpfABS, l2Off+9)
	jeq(ipProtoTCP, "ipv4_tcp", "")
	jeq(ipProtoUDP, "ipv4_udp", "reject")

	// IPv4 TCP
	label("ipv4_tcp")
	if len(tcp) == 0 {
		ja("reject")
	} else {
		emit(bpfLDX|bpfB|bpfMSH, l2Off) // X = IPv4 IHL
		// Check dst port (l2Off + X + 2)
		emit(bpfLD|bpfH|bpfIND, l2Off+2)
		for _, p := range tcp {
			jeq(uint32(p), "accept", "")
		}
		// Check src port (l2Off + X + 0)
		emit(bpfLD|bpfH|bpfIND, l2Off)
		for _, p := range tcp {
			jeq(uint32(p), "accept", "")
		}
		ja("reject")
	}

	// IPv4 UDP (QUIC Initial)
	label("ipv4_udp")
	if len(quic) == 0 {
		ja("reject")
	} else {
		emit(bpfLDX|bpfB|bpfMSH, l2Off) // X = IPv4 IHL
		// Check udp[8] & 0xf0 == 0xc0 (QUIC v1 Initial long header)
		emit(bpfLD|bpfB|bpfIND, l2Off+8)
		emit(bpfALU|bpfAND|bpfK, 0xf0)
		jeq(0xc0, "", "reject")
		// Check dst port
		emit(bpfLD|bpfH|bpfIND, l2Off+2)
		for _, p := range quic {
			jeq(uint32(p), "accept", "")
		}
		// Check src port
		emit(bpfLD|bpfH|bpfIND, l2Off)
		for _, p := range quic {
			jeq(uint32(p), "accept", "")
		}
		ja("reject")
	}

	// IPv6 branch (fixed 40-byte header)
	label("ipv6")
	emit(bpfLD|bpfB|bpfABS, l2Off+6) // Next Header
	jeq(ipProtoTCP, "ipv6_tcp", "")
	jeq(ipProtoUDP, "ipv6_udp", "reject")

	// IPv6 TCP
	label("ipv6_tcp")
	if len(tcp) == 0 {
		ja("reject")
	} else {
		emit(bpfLD|bpfH|bpfABS, l2Off+42) // dst port
		for _, p := range tcp {
			jeq(uint32(p), "accept", "")
		}
		emit(bpfLD|bpfH|bpfABS, l2Off+40) // src port
		for _, p := range tcp {
			jeq(uint32(p), "accept", "")
		}
		ja("reject")
	}

	// IPv6 UDP (QUIC Initial)
	label("ipv6_udp")
	if len(quic) == 0 {
		ja("reject")
	} else {
		// Check udp[8] & 0xf0 == 0xc0 at l2Off + 40 + 8
		emit(bpfLD|bpfB|bpfABS, l2Off+48)
		emit(bpfALU|bpfAND|bpfK, 0xf0)
		jeq(0xc0, "", "reject")
		emit(bpfLD|bpfH|bpfABS, l2Off+42) // dst port
		for _, p := range quic {
			jeq(uint32(p), "accept", "")
		}
		emit(bpfLD|bpfH|bpfABS, l2Off+40) // src port
		for _, p := range quic {
			jeq(uint32(p), "accept", "")
		}
		ja("reject")
	}

	label("accept")
	emit(bpfRET|bpfK, bpfSnapLen)

	label("reject")
	emit(bpfRET|bpfK, 0)

	// Resolve symbolic labels into relative offsets.
	out := make([]BPFInstruction, len(ops))
	for i, op := range ops {
		ins := BPFInstruction{Code: op.code, K: op.k}
		if op.jaLbl != "" {
			ins.K = uint32(labels[op.jaLbl] - (i + 1))
		}
		if op.jtLbl != "" {
			ins.Jt = uint8(labels[op.jtLbl] - (i + 1))
		}
		if op.jfLbl != "" {
			ins.Jf = uint8(labels[op.jfLbl] - (i + 1))
		}
		out[i] = ins
	}
	return out
}

func uniqueSortedPorts(ports []uint16) []uint16 {
	if len(ports) == 0 {
		return nil
	}
	seen := make(map[uint16]struct{}, len(ports))
	var out []uint16
	for _, p := range ports {
		if p == 0 {
			continue
		}
		if _, ok := seen[p]; !ok {
			seen[p] = struct{}{}
			out = append(out, p)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out
}
