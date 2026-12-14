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
	bpfLD  = 0x00
	bpfLDX = 0x01
	bpfALU = 0x04
	bpfJMP = 0x05
	bpfRET = 0x06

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
//   - UDP and TCP packets to/from port 53 (plain DNS queries and responses, used only to
//     name destinations)
//
// It handles IPv4 and IPv6 across DLT_EN10MB (Ethernet), DLT_NULL (BSD/utun), and DLT_RAW (L3).
func BuildBPFFilter(lt LinkType, tcpPorts, quicPorts []uint16) []BPFInstruction {
	// DNS over TCP shares the TCP port block; DNS over UDP gets its own check ahead of the
	// QUIC Initial test because its payload is not a QUIC long header.
	tcp := uniqueSortedPorts(append(append([]uint16(nil), tcpPorts...), dnsPort))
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
		return acceptAllBPF()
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

	// Each section ends with its own local RET instructions instead of sharing a single
	// accept/reject pair at the very end of the program. Classic BPF conditional jumps are
	// forward-only with an 8-bit offset (max 255), so shared terminals would become
	// unreachable once the port lists grow; local terminals keep jumps short.
	retAccept := func(name string) {
		label(name)
		emit(bpfRET|bpfK, bpfSnapLen)
	}
	retReject := func(name string) {
		label(name)
		emit(bpfRET|bpfK, 0)
	}
	// portBlock emits "accept if the loaded half-word matches any port" for dst then src,
	// falling through to a local reject.
	portBlock := func(prefix string, ports []uint16, loadDst, loadSrc func()) {
		acc := prefix + "_acc"
		loadDst()
		for _, p := range ports {
			jeq(uint32(p), acc, "")
		}
		loadSrc()
		for _, p := range ports {
			jeq(uint32(p), acc, "")
		}
		retReject(prefix + "_rej")
		retAccept(acc)
	}

	// L2 / IP version dispatch.
	if lt == LinkTypeEthernet {
		emit(bpfLD|bpfH|bpfABS, 12) // EtherType
		jeq(0x0800, "ipv4", "")
		jeq(0x86dd, "ipv6", "")
		jeq(0x8100, "l2_acc", "l2_rej") // VLAN tagged -> userspace fast path
		retAccept("l2_acc")
		retReject("l2_rej")
	} else {
		emit(bpfLD|bpfB|bpfABS, l2Off)
		emit(bpfALU|bpfAND|bpfK, 0xf0)
		jeq(0x40, "ipv4", "")
		jeq(0x60, "ipv6", "l2_rej")
		retReject("l2_rej")
	}

	// IPv4 branch
	label("ipv4")
	// Reject non-zero fragment offset (frag & 0x1fff != 0)
	emit(bpfLD|bpfH|bpfABS, l2Off+6)
	emit(bpfALU|bpfAND|bpfK, 0x1fff)
	jeq(0, "", "ipv4_rej")
	// Protocol byte at l2Off + 9
	emit(bpfLD|bpfB|bpfABS, l2Off+9)
	jeq(ipProtoTCP, "ipv4_tcp", "")
	jeq(ipProtoUDP, "ipv4_udp", "ipv4_rej")
	retReject("ipv4_rej")

	// IPv4 TCP
	label("ipv4_tcp")
	if len(tcp) == 0 {
		retReject("ipv4_tcp_rej")
	} else {
		emit(bpfLDX|bpfB|bpfMSH, l2Off) // X = IPv4 IHL
		portBlock("ipv4_tcp", tcp,
			func() { emit(bpfLD|bpfH|bpfIND, l2Off+2) }, // dst port (l2Off + X + 2)
			func() { emit(bpfLD|bpfH|bpfIND, l2Off) },   // src port (l2Off + X + 0)
		)
	}

	// IPv4 UDP (DNS, then QUIC Initial)
	label("ipv4_udp")
	emit(bpfLDX|bpfB|bpfMSH, l2Off)  // X = IPv4 IHL
	emit(bpfLD|bpfH|bpfIND, l2Off+2) // dst port
	jeq(dnsPort, "ipv4_udp_dns_acc", "")
	emit(bpfLD|bpfH|bpfIND, l2Off) // src port
	jeq(dnsPort, "ipv4_udp_dns_acc", "")
	if len(quic) == 0 {
		retReject("ipv4_udp_rej")
	} else {
		// Check udp[8] & 0xf0 == 0xc0 (QUIC v1 Initial long header)
		emit(bpfLD|bpfB|bpfIND, l2Off+8)
		emit(bpfALU|bpfAND|bpfK, 0xf0)
		jeq(0xc0, "", "ipv4_udp_rej")
		portBlock("ipv4_udp", quic,
			func() { emit(bpfLD|bpfH|bpfIND, l2Off+2) },
			func() { emit(bpfLD|bpfH|bpfIND, l2Off) },
		)
	}
	retAccept("ipv4_udp_dns_acc")

	// IPv6 branch (fixed 40-byte header)
	label("ipv6")
	emit(bpfLD|bpfB|bpfABS, l2Off+6) // Next Header
	jeq(ipProtoTCP, "ipv6_tcp", "")
	jeq(ipProtoUDP, "ipv6_udp", "ipv6_rej")
	retReject("ipv6_rej")

	// IPv6 TCP
	label("ipv6_tcp")
	if len(tcp) == 0 {
		retReject("ipv6_tcp_rej")
	} else {
		portBlock("ipv6_tcp", tcp,
			func() { emit(bpfLD|bpfH|bpfABS, l2Off+42) }, // dst port
			func() { emit(bpfLD|bpfH|bpfABS, l2Off+40) }, // src port
		)
	}

	// IPv6 UDP (DNS, then QUIC Initial)
	label("ipv6_udp")
	emit(bpfLD|bpfH|bpfABS, l2Off+42) // dst port
	jeq(dnsPort, "ipv6_udp_dns_acc", "")
	emit(bpfLD|bpfH|bpfABS, l2Off+40) // src port
	jeq(dnsPort, "ipv6_udp_dns_acc", "")
	if len(quic) == 0 {
		retReject("ipv6_udp_rej")
	} else {
		// Check udp[8] & 0xf0 == 0xc0 at l2Off + 40 + 8
		emit(bpfLD|bpfB|bpfABS, l2Off+48)
		emit(bpfALU|bpfAND|bpfK, 0xf0)
		jeq(0xc0, "", "ipv6_udp_rej")
		portBlock("ipv6_udp", quic,
			func() { emit(bpfLD|bpfH|bpfABS, l2Off+42) },
			func() { emit(bpfLD|bpfH|bpfABS, l2Off+40) },
		)
	}
	retAccept("ipv6_udp_dns_acc")

	// Resolve symbolic labels into relative offsets. If any conditional jump does not fit in
	// the 8-bit forward offset (very long port lists), fall back to an accept-all program:
	// the userspace Extractor re-filters by port, so this only costs CPU, never correctness.
	resolve := func(from int, lbl string) (int, bool) {
		dst, ok := labels[lbl]
		if !ok {
			return 0, false
		}
		d := dst - (from + 1)
		return d, d >= 0
	}
	out := make([]BPFInstruction, len(ops))
	for i, op := range ops {
		ins := BPFInstruction{Code: op.code, K: op.k}
		if op.jaLbl != "" {
			d, ok := resolve(i, op.jaLbl)
			if !ok {
				return acceptAllBPF()
			}
			ins.K = uint32(d)
		}
		if op.jtLbl != "" {
			d, ok := resolve(i, op.jtLbl)
			if !ok || d > 255 {
				return acceptAllBPF()
			}
			ins.Jt = uint8(d)
		}
		if op.jfLbl != "" {
			d, ok := resolve(i, op.jfLbl)
			if !ok || d > 255 {
				return acceptAllBPF()
			}
			ins.Jf = uint8(d)
		}
		out[i] = ins
	}
	return out
}

// acceptAllBPF returns a single-instruction program that accepts every packet.
func acceptAllBPF() []BPFInstruction {
	return []BPFInstruction{{Code: bpfRET | bpfK, K: bpfSnapLen}}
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
