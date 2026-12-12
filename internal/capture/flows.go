package capture

import (
	"bytes"
	"encoding/binary"
	"net/netip"
	"sort"
	"time"

	"pqc-monitor/internal/handshake"
	"pqc-monitor/internal/model"
	"pqc-monitor/internal/sockets"
)

const (
	// MaxFlowDirBytes strictly caps reassembly buffers per direction per flow (16 KiB).
	MaxFlowDirBytes = 16 * 1024
	// DefaultFlowTimeout expires incomplete handshakes after 10 seconds.
	DefaultFlowTimeout = 10 * time.Second
)

// CapturedObservation pairs a normalized 5-tuple FlowKey with the extracted handshake Observation.
type CapturedObservation struct {
	Flow        sockets.FlowKey
	Observation model.Observation
}

// ExtractorConfig configures ports, local IPs, and timeouts for the handshake Extractor.
type ExtractorConfig struct {
	TLSPorts    []uint16
	SSHPorts    []uint16
	QUICPorts   []uint16
	LocalIPs    map[netip.Addr]struct{}
	FlowTimeout time.Duration
	Clock       func() time.Time
}

type flowState struct {
	key        sockets.FlowKey
	protocol   string // "tls", "ssh", "quic"
	createdAt  time.Time
	lastSeenAt time.Time

	// TCP reassembly buffers (strictly capped at MaxFlowDirBytes each).
	clientTCP tcpStreamBuf
	serverTCP tcpStreamBuf

	// QUIC Initial reassembly buffers and DCID.
	quicClientDCID []byte
	clientQUIC     *handshake.CryptoAssembler
	serverQUIC     *handshake.CryptoAssembler

	// Extracted handshake metadata.
	clientHello *handshake.ClientHelloInfo
	serverHello *handshake.ServerHelloInfo
	serverScanOffset int // offset in serverTCP buffer past any HelloRetryRequest

	sshClient *handshake.SSHInfo
	sshServer *handshake.SSHInfo
}

// Extractor processes raw packets in memory using a fast-path filter and bounded
// per-flow reassembly, emitting only handshake metadata observations.
type Extractor struct {
	tlsPorts    map[uint16]struct{}
	sshPorts    map[uint16]struct{}
	quicPorts   map[uint16]struct{}
	localIPs    map[netip.Addr]struct{}
	flowTimeout time.Duration
	now         func() time.Time

	flows map[sockets.FlowKey]*flowState
}

// NewExtractor constructs a handshake Extractor.
func NewExtractor(cfg ExtractorConfig) *Extractor {
	timeout := cfg.FlowTimeout
	if timeout <= 0 {
		timeout = DefaultFlowTimeout
	}
	clock := cfg.Clock
	if clock == nil {
		clock = time.Now
	}
	e := &Extractor{
		tlsPorts:    toPortSet(cfg.TLSPorts),
		sshPorts:    toPortSet(cfg.SSHPorts),
		quicPorts:   toPortSet(cfg.QUICPorts),
		localIPs:    cfg.LocalIPs,
		flowTimeout: timeout,
		now:         clock,
		flows:       make(map[sockets.FlowKey]*flowState),
	}
	if len(e.tlsPorts) == 0 {
		e.tlsPorts = toPortSet([]uint16{443, 8443, 993, 995, 465, 636, 853, 5223})
	}
	if len(e.sshPorts) == 0 {
		e.sshPorts = toPortSet([]uint16{22})
	}
	if len(e.quicPorts) == 0 {
		e.quicPorts = toPortSet([]uint16{443})
	}
	return e
}

// ActiveFlows returns the number of handshakes currently being tracked in memory.
func (e *Extractor) ActiveFlows() int {
	return len(e.flows)
}

// ProcessPacket feeds one captured packet through the fast path and returns any
// completed observation (usually nil until the handshake finishes).
func (e *Extractor) ProcessPacket(raw RawPacket) *CapturedObservation {
	pkt, ok := ParsePacket(raw.Data, raw.LinkType)
	if !ok || len(pkt.Payload) == 0 {
		return nil
	}

	ts := raw.CapturedAt
	if ts.IsZero() {
		ts = e.now()
	}

	switch pkt.Proto {
	case ipProtoTCP:
		return e.processTCP(pkt, raw.Direction, ts)
	case ipProtoUDP:
		return e.processUDP(pkt, raw.Direction, ts)
	default:
		return nil
	}
}

// Expire checks all tracked flows against the 10-second handshake timeout, discards their
// reassembly buffers, and emits partial observations when a ClientHello or client KEXINIT
// was seen without a server response.
func (e *Extractor) Expire(now time.Time) []CapturedObservation {
	if now.IsZero() {
		now = e.now()
	}
	var partials []CapturedObservation
	for key, fs := range e.flows {
		if now.Sub(fs.createdAt) < e.flowTimeout {
			continue
		}
		if obs := buildPartialObservation(fs, now); obs != nil {
			partials = append(partials, *obs)
		}
		delete(e.flows, key)
	}
	return partials
}

func (e *Extractor) classifyDirection(pkt ParsedPacket, dir PacketDirection, portSetA, portSetB map[uint16]struct{}) (flow sockets.FlowKey, fromClient bool, proto string, ok bool) {
	transport := model.TransportTCP
	if pkt.Proto == ipProtoUDP {
		transport = model.TransportQUIC
	}

	portProto := func(port uint16) string {
		if pkt.Proto == ipProtoUDP {
			if _, ok := portSetA[port]; ok {
				return "quic"
			}
			return ""
		}
		if _, ok := portSetA[port]; ok {
			return "tls"
		}
		if _, ok := portSetB[port]; ok {
			return "ssh"
		}
		return ""
	}

	dstProto := portProto(pkt.DstPort)
	srcProto := portProto(pkt.SrcPort)
	if dstProto == "" && srcProto == "" {
		return sockets.FlowKey{}, false, "", false
	}

	// Determine client -> server vs server -> client using local IPs, packet direction, or port.
	isSrcLocal := e.isLocalIP(pkt.SrcIP) || dir == DirOutgoing
	isDstLocal := e.isLocalIP(pkt.DstIP) || dir == DirIncoming

	if dstProto != "" && (isSrcLocal || !isDstLocal || srcProto == "") {
		return sockets.FlowKey{
			Transport:  transport,
			LocalIP:    pkt.SrcIP.String(),
			LocalPort:  pkt.SrcPort,
			RemoteIP:   pkt.DstIP.String(),
			RemotePort: pkt.DstPort,
		}, true, dstProto, true
	}
	if srcProto != "" {
		return sockets.FlowKey{
			Transport:  transport,
			LocalIP:    pkt.DstIP.String(),
			LocalPort:  pkt.DstPort,
			RemoteIP:   pkt.SrcIP.String(),
			RemotePort: pkt.SrcPort,
		}, false, srcProto, true
	}
	return sockets.FlowKey{}, false, "", false
}

func (e *Extractor) isLocalIP(ip netip.Addr) bool {
	if len(e.localIPs) == 0 {
		return false
	}
	_, ok := e.localIPs[ip.Unmap()]
	return ok
}

func (e *Extractor) processTCP(pkt ParsedPacket, dir PacketDirection, ts time.Time) *CapturedObservation {
	key, fromClient, proto, ok := e.classifyDirection(pkt, dir, e.tlsPorts, e.sshPorts)
	if !ok {
		return nil
	}

	fs, tracked := e.flows[key]
	if !tracked {
		// Fast path (design D4): drop packets for untracked flows unless they start a TLS
		// handshake record (0x16 0x03) or an SSH banner ("SSH-").
		if !isTCPHandshakeStart(proto, pkt.Payload) {
			return nil
		}
		fs = &flowState{
			key:        key,
			protocol:   proto,
			createdAt:  ts,
			lastSeenAt: ts,
		}
		e.flows[key] = fs
	}
	fs.lastSeenAt = ts

	if fromClient {
		if !fs.clientTCP.Add(pkt.TCPSeq, pkt.Payload) {
			// Exceeded 16 KiB limit without completing -> drop flow.
			delete(e.flows, key)
			return nil
		}
	} else {
		if !fs.serverTCP.Add(pkt.TCPSeq, pkt.Payload) {
			delete(e.flows, key)
			return nil
		}
	}

	switch fs.protocol {
	case "tls":
		return e.tryExtractTLS(fs, ts)
	case "ssh":
		return e.tryExtractSSH(fs, ts)
	default:
		return nil
	}
}

func (e *Extractor) processUDP(pkt ParsedPacket, dir PacketDirection, ts time.Time) *CapturedObservation {
	// Fast path: only QUIC v1 Initial packets (first byte 0xc0..0xcf).
	if !handshake.IsQUICInitialFirstByte(pkt.Payload[0]) {
		return nil
	}
	key, fromClient, _, ok := e.classifyDirection(pkt, dir, e.quicPorts, nil)
	if !ok {
		return nil
	}

	fs, tracked := e.flows[key]
	if !tracked {
		if !fromClient {
			// We need the client's DCID to derive Initial keys.
			return nil
		}
		hdr, err := handshake.ParseQUICLongHeader(pkt.Payload)
		if err != nil || hdr.Version != handshake.QUICVersion1 || hdr.PacketType != handshake.QUICLongPacketInitial {
			return nil
		}
		fs = &flowState{
			key:            key,
			protocol:       "quic",
			createdAt:      ts,
			lastSeenAt:     ts,
			quicClientDCID: append([]byte(nil), hdr.DCID...),
			clientQUIC:     handshake.NewCryptoAssembler(MaxFlowDirBytes),
			serverQUIC:     handshake.NewCryptoAssembler(MaxFlowDirBytes),
		}
		e.flows[key] = fs
	}
	fs.lastSeenAt = ts

	// Walk coalesced packets in the UDP datagram for Initial packets.
	pos := 0
	for pos < len(pkt.Payload) {
		sub := pkt.Payload[pos:]
		if !handshake.IsQUICLongHeader(sub[0]) {
			break
		}
		hdr, err := handshake.ParseQUICLongHeader(sub)
		if err != nil || hdr.PacketEnd <= 0 || hdr.PacketEnd > len(sub) {
			break
		}
		if hdr.Version == handshake.QUICVersion1 && hdr.PacketType == handshake.QUICLongPacketInitial {
			dec, dErr := handshake.DecryptQUICInitial(sub[:hdr.PacketEnd], fs.quicClientDCID, !fromClient)
			if dErr == nil {
				frames, _ := handshake.ParseQUICInitialFrames(dec.Payload)
				for _, fr := range frames {
					if fromClient {
						if err := fs.clientQUIC.Add(fr.Offset, fr.Data); err != nil {
							delete(e.flows, key)
							return nil
						}
					} else {
						if err := fs.serverQUIC.Add(fr.Offset, fr.Data); err != nil {
							delete(e.flows, key)
							return nil
						}
					}
				}
			}
		}
		pos += hdr.PacketEnd
	}

	if fs.clientHello == nil {
		if data := fs.clientQUIC.Contiguous(); len(data) > 0 {
			if ch, err := handshake.ParseClientHello(data); err == nil {
				fs.clientHello = ch
			}
		}
	}
	if fs.serverHello == nil {
		if data := fs.serverQUIC.Contiguous(); len(data) > 0 {
			if sh, err := handshake.ParseServerHello(data); err == nil && !sh.IsHelloRetryRequest {
				fs.serverHello = sh
			}
		}
	}

	if fs.clientHello != nil && fs.serverHello != nil {
		obs := buildTLSObservation(fs, model.TransportQUIC, ts, false)
		delete(e.flows, key)
		return &CapturedObservation{Flow: key, Observation: obs}
	}
	return nil
}

func (e *Extractor) tryExtractTLS(fs *flowState, ts time.Time) *CapturedObservation {
	if fs.clientHello == nil {
		if cData := fs.clientTCP.Contiguous(); len(cData) >= 5 {
			if ch, err := handshake.ParseClientHello(cData); err == nil {
				fs.clientHello = ch
			}
		}
	}

	if fs.serverHello == nil {
		if sData := fs.serverTCP.Contiguous(); len(sData) > fs.serverScanOffset {
			for fs.serverScanOffset < len(sData) {
				rem := sData[fs.serverScanOffset:]
				if len(rem) < 5 {
					break
				}
				// Skip non-handshake records (e.g., ChangeCipherSpec 0x14 after HRR).
				if rem[0] != 0x16 {
					recLen := int(binary.BigEndian.Uint16(rem[3:5]))
					if 5+recLen > len(rem) {
						break
					}
					fs.serverScanOffset += 5 + recLen
					continue
				}
				payload, consumed, err := handshake.UnwrapTLSHandshakeRecords(rem)
				if err != nil {
					break
				}
				sh, err := handshake.ParseServerHello(payload)
				if err != nil {
					break
				}
				fs.serverScanOffset += consumed
				if sh.IsHelloRetryRequest {
					// Continue scanning subsequent records for the real ServerHello after HRR.
					continue
				}
				fs.serverHello = sh
				break
			}
		}
	}

	if fs.clientHello != nil && fs.serverHello != nil {
		obs := buildTLSObservation(fs, model.TransportTCP, ts, false)
		delete(e.flows, fs.key)
		return &CapturedObservation{Flow: fs.key, Observation: obs}
	}
	return nil
}

func (e *Extractor) tryExtractSSH(fs *flowState, ts time.Time) *CapturedObservation {
	if fs.sshClient == nil {
		if cData := fs.clientTCP.Contiguous(); len(cData) > 0 {
			if info, err := handshake.ParseKEXINIT(cData); err == nil {
				fs.sshClient = info
			}
		}
	}
	if fs.sshServer == nil {
		if sData := fs.serverTCP.Contiguous(); len(sData) > 0 {
			if info, err := handshake.ParseKEXINIT(sData); err == nil {
				fs.sshServer = info
			}
		}
	}
	if fs.sshClient != nil && fs.sshServer != nil {
		selected := handshake.NegotiateKEX(fs.sshClient.KEXAlgorithms, fs.sshServer.KEXAlgorithms)
		clientPQC := false
		for _, alg := range fs.sshClient.KEXAlgorithms {
			if model.IsPQCSSHKEX(alg) {
				clientPQC = true
				break
			}
		}
		obs := model.Observation{
			Transport:        model.TransportTCP,
			Protocol:         "ssh",
			ClientOfferedPQC: clientPQC,
			SSHClientKEX:     append([]string(nil), fs.sshClient.KEXAlgorithms...),
			SSHServerKEX:     append([]string(nil), fs.sshServer.KEXAlgorithms...),
			SelectedKEX:      selected,
			SSHBanner:        fs.sshServer.Banner,
			ObservedAt:       ts.UTC(),
		}
		delete(e.flows, fs.key)
		return &CapturedObservation{Flow: fs.key, Observation: obs}
	}
	return nil
}

func buildTLSObservation(fs *flowState, transport string, ts time.Time, partial bool) model.Observation {
	obs := model.Observation{
		Transport:  transport,
		Protocol:   "tls",
		Partial:    partial,
		ObservedAt: ts.UTC(),
	}
	if fs.clientHello != nil {
		obs.TLSVersion = fs.clientHello.Version
		obs.TLSVersionName = handshake.TLSVersionName(fs.clientHello.Version)
		obs.ClientOfferedPQC = fs.clientHello.ClientOfferedPQC
		obs.SNI = fs.clientHello.SNI
		obs.ECH = fs.clientHello.ECH
		for _, g := range fs.clientHello.SupportedGroups {
			obs.OfferedGroups = append(obs.OfferedGroups, handshake.TLSGroupName(g))
		}
		for _, g := range fs.clientHello.KeyShareGroups {
			obs.KeyShareGroups = append(obs.KeyShareGroups, handshake.TLSGroupName(g))
		}
	}
	if fs.serverHello != nil {
		obs.TLSVersion = fs.serverHello.Version
		obs.TLSVersionName = handshake.TLSVersionName(fs.serverHello.Version)
		obs.SelectedGroupID = fs.serverHello.SelectedGroup
		obs.SelectedGroup = handshake.TLSGroupName(fs.serverHello.SelectedGroup)
	}
	return obs
}

func buildPartialObservation(fs *flowState, ts time.Time) *CapturedObservation {
	switch fs.protocol {
	case "tls":
		if fs.clientHello == nil {
			return nil
		}
		return &CapturedObservation{
			Flow:        fs.key,
			Observation: buildTLSObservation(fs, model.TransportTCP, ts, true),
		}
	case "quic":
		if fs.clientHello == nil {
			return nil
		}
		return &CapturedObservation{
			Flow:        fs.key,
			Observation: buildTLSObservation(fs, model.TransportQUIC, ts, true),
		}
	case "ssh":
		if fs.sshClient == nil {
			return nil
		}
		clientPQC := false
		for _, alg := range fs.sshClient.KEXAlgorithms {
			if model.IsPQCSSHKEX(alg) {
				clientPQC = true
				break
			}
		}
		return &CapturedObservation{
			Flow: fs.key,
			Observation: model.Observation{
				Transport:        model.TransportTCP,
				Protocol:         "ssh",
				ClientOfferedPQC: clientPQC,
				SSHClientKEX:     append([]string(nil), fs.sshClient.KEXAlgorithms...),
				Partial:          true,
				ObservedAt:       ts.UTC(),
			},
		}
	default:
		return nil
	}
}

func isTCPHandshakeStart(proto string, payload []byte) bool {
	switch proto {
	case "tls":
		return len(payload) >= 2 && payload[0] == 0x16 && payload[1] == 0x03
	case "ssh":
		return bytes.HasPrefix(payload, []byte("SSH-"))
	default:
		return false
	}
}

func toPortSet(ports []uint16) map[uint16]struct{} {
	m := make(map[uint16]struct{}, len(ports))
	for _, p := range ports {
		if p > 0 {
			m[p] = struct{}{}
		}
	}
	return m
}

type tcpRange struct {
	start int
	end   int
}

// tcpStreamBuf reassembles out-of-order TCP segments for one direction up to MaxFlowDirBytes.
type tcpStreamBuf struct {
	initialized bool
	baseSeq     uint32
	buf         []byte
	ranges      []tcpRange
}

func (b *tcpStreamBuf) Add(seq uint32, payload []byte) bool {
	if len(payload) == 0 {
		return true
	}
	if !b.initialized {
		b.initialized = true
		b.baseSeq = seq
	}
	// Signed wrap-safe relative offset from baseSeq.
	rel := int32(seq - b.baseSeq)
	if rel < 0 {
		// Segment precedes our baseSeq (retransmit or out-of-order first segment before base).
		shift := int(-rel)
		if shift > MaxFlowDirBytes {
			return true
		}
		if len(b.buf)+shift > MaxFlowDirBytes {
			return false
		}
		// Prepend space and shift existing ranges right.
		newBuf := make([]byte, len(b.buf)+shift)
		copy(newBuf[shift:], b.buf)
		b.buf = newBuf
		b.baseSeq = seq
		for i := range b.ranges {
			b.ranges[i].start += shift
			b.ranges[i].end += shift
		}
		rel = 0
	}

	start := int(rel)
	end := start + len(payload)
	if end > MaxFlowDirBytes {
		return false
	}
	if end > len(b.buf) {
		grown := make([]byte, end)
		copy(grown, b.buf)
		b.buf = grown
	}
	copy(b.buf[start:end], payload)
	b.ranges = mergeTCPRanges(append(b.ranges, tcpRange{start: start, end: end}))
	return true
}

func (b *tcpStreamBuf) Contiguous() []byte {
	if !b.initialized || len(b.ranges) == 0 || b.ranges[0].start != 0 {
		return nil
	}
	return b.buf[:b.ranges[0].end]
}

func mergeTCPRanges(ranges []tcpRange) []tcpRange {
	if len(ranges) <= 1 {
		return ranges
	}
	sort.Slice(ranges, func(i, j int) bool {
		if ranges[i].start == ranges[j].start {
			return ranges[i].end < ranges[j].end
		}
		return ranges[i].start < ranges[j].start
	})
	merged := ranges[:1]
	for _, r := range ranges[1:] {
		last := &merged[len(merged)-1]
		if r.start <= last.end {
			if r.end > last.end {
				last.end = r.end
			}
		} else {
			merged = append(merged, r)
		}
	}
	return merged
}
