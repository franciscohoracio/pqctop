package capture

import (
	"container/list"
	"net/netip"
	"time"
)

const (
	// DNSQueryWindow is how long an outgoing DNS query waits for its response. A response that
	// arrives later, or that matches no observed query, is discarded.
	DNSQueryWindow = 5 * time.Second
	// DefaultMaxPendingDNSQueries caps the outgoing queries held while waiting for a response.
	DefaultMaxPendingDNSQueries = 1024
)

// DNSAnswer is a validated DNS response: the addresses that the question name (through its
// CNAME chain) resolved to. It carries no other data from the packet.
type DNSAnswer struct {
	Name       string
	Addrs      []netip.Addr
	ObservedAt time.Time
}

type dnsQueryKey struct {
	client netip.AddrPort
	server netip.AddrPort
	id     uint16
	tcp    bool
}

type dnsPendingQuery struct {
	key   dnsQueryKey
	name  string
	qtype uint16
	at    time.Time
	elem  *list.Element
}

// dnsTracker remembers outgoing DNS queries so that only responses to queries this host
// actually sent are accepted: an unsolicited or spoofed response, a late one, or one whose
// identifier, endpoints or question differ is ignored. It is owned by the Extractor and used
// from its single goroutine, so it needs no locking.
type dnsTracker struct {
	max     int
	pending map[dnsQueryKey]*dnsPendingQuery
	order   *list.List // *dnsPendingQuery, oldest at Front
}

func newDNSTracker(max int) *dnsTracker {
	if max <= 0 {
		max = DefaultMaxPendingDNSQueries
	}
	return &dnsTracker{max: max, pending: make(map[dnsQueryKey]*dnsPendingQuery), order: list.New()}
}

// addQuery records an outgoing query and reports how many older queries were evicted to stay
// within the cap.
func (t *dnsTracker) addQuery(key dnsQueryKey, name string, qtype uint16, at time.Time) (evicted int) {
	if old, ok := t.pending[key]; ok {
		t.remove(old)
	}
	for len(t.pending) >= t.max {
		front := t.order.Front()
		if front == nil {
			break
		}
		t.remove(front.Value.(*dnsPendingQuery))
		evicted++
	}
	q := &dnsPendingQuery{key: key, name: name, qtype: qtype, at: at}
	q.elem = t.order.PushBack(q)
	t.pending[key] = q
	return evicted
}

// matchResponse consumes the pending query a response answers, if any, and reports whether the
// response is acceptable.
func (t *dnsTracker) matchResponse(key dnsQueryKey, name string, qtype uint16, at time.Time) bool {
	q, ok := t.pending[key]
	if !ok {
		return false
	}
	if q.name != name || q.qtype != qtype {
		return false // keep waiting: the real response may still arrive
	}
	t.remove(q)
	return at.Sub(q.at) <= DNSQueryWindow
}

// expire drops queries older than DNSQueryWindow.
func (t *dnsTracker) expire(now time.Time) {
	for e := t.order.Front(); e != nil; {
		q := e.Value.(*dnsPendingQuery)
		if now.Sub(q.at) <= DNSQueryWindow {
			break // creation order: everything after is newer
		}
		e = e.Next()
		t.remove(q)
	}
}

func (t *dnsTracker) remove(q *dnsPendingQuery) {
	if q.elem != nil {
		t.order.Remove(q.elem)
		q.elem = nil
	}
	delete(t.pending, q.key)
}

func (t *dnsTracker) len() int { return len(t.pending) }

// processDNS handles a UDP or TCP packet to or from port 53. Outgoing queries are recorded;
// incoming responses are accepted only when they answer a recorded query, and then their
// addresses are queued for TakeDNSAnswers.
func (e *Extractor) processDNS(pkt ParsedPacket, dir PacketDirection, ts time.Time) {
	tcp := pkt.Proto == ipProtoTCP
	isQuery := pkt.DstPort == dnsPort && pkt.SrcPort != dnsPort
	isResponse := pkt.SrcPort == dnsPort && pkt.DstPort != dnsPort
	if !isQuery && !isResponse {
		return
	}

	// Only queries this host sends, and responses addressed to it. A host acting as a DNS
	// server for others is not the client whose connections we are naming.
	if isQuery && (dir == DirIncoming || (dir == DirUnknown && len(e.localIPs) > 0 && !e.isLocalIP(pkt.SrcIP))) {
		return
	}
	if isResponse && (dir == DirOutgoing || (dir == DirUnknown && len(e.localIPs) > 0 && !e.isLocalIP(pkt.DstIP))) {
		return
	}

	msg, ok := dnsPayload(pkt.Payload, tcp)
	if !ok {
		return
	}
	m, ok := parseDNSMessage(msg)
	if !ok || m.Response != isResponse {
		return
	}

	if isQuery {
		key := dnsQueryKey{
			client: netip.AddrPortFrom(pkt.SrcIP.Unmap(), pkt.SrcPort),
			server: netip.AddrPortFrom(pkt.DstIP.Unmap(), pkt.DstPort),
			id:     m.ID,
			tcp:    tcp,
		}
		e.evicted += uint64(e.dns.addQuery(key, m.QName, m.QType, ts))
		return
	}

	key := dnsQueryKey{
		client: netip.AddrPortFrom(pkt.DstIP.Unmap(), pkt.DstPort),
		server: netip.AddrPortFrom(pkt.SrcIP.Unmap(), pkt.SrcPort),
		id:     m.ID,
		tcp:    tcp,
	}
	if !e.dns.matchResponse(key, m.QName, m.QType, ts) {
		return
	}
	if m.RCode != 0 || len(m.Addrs) == 0 {
		return
	}
	e.dnsOut = append(e.dnsOut, DNSAnswer{Name: m.QName, Addrs: m.Addrs, ObservedAt: ts})
}

// TakeDNSAnswers returns and clears the DNS answers accepted since the previous call.
func (e *Extractor) TakeDNSAnswers() []DNSAnswer {
	out := e.dnsOut
	e.dnsOut = nil
	return out
}

// PendingDNSQueries returns how many outgoing DNS queries are waiting for a response.
func (e *Extractor) PendingDNSQueries() int {
	return e.dns.len()
}
