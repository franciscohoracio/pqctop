package store

import (
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"pqc-monitor/internal/model"
	"pqc-monitor/internal/names"
)

// DefaultDebounce is the minimum grouping window for store update notifications (spec: 500 ms).
const DefaultDebounce = 500 * time.Millisecond

// ConnKey uniquely identifies an (app, host, port) entry in the session store.
type ConnKey struct {
	App        string
	RemoteIP   string
	RemotePort uint16
}

// Store owns the in-memory session inventory, recalculates verdicts via model pure functions,
// and publishes debounced snapshots to subscribers (SSE clients).
type Store struct {
	debounce time.Duration
	now      func() time.Time

	mu          sync.RWMutex
	conns       map[ConnKey]*model.Connection
	subscribers map[int]chan model.Snapshot
	nextSubID   int
	timer       *time.Timer
	dirty       bool
	closed      bool
}

// Option configures a Store.
type Option func(*Store)

// WithDebounce overrides the event bus debounce window (default 500 ms).
func WithDebounce(d time.Duration) Option {
	return func(s *Store) {
		if d > 0 {
			s.debounce = d
		}
	}
}

// WithClock overrides the clock used for Snapshot timestamps.
func WithClock(fn func() time.Time) Option {
	return func(s *Store) {
		if fn != nil {
			s.now = fn
		}
	}
}

// New creates an empty Store.
func New(opts ...Option) *Store {
	s := &Store{
		debounce:    DefaultDebounce,
		now:         time.Now,
		conns:       make(map[ConnKey]*model.Connection),
		subscribers: make(map[int]chan model.Snapshot),
	}
	for _, opt := range opts {
		opt(s)
	}
	return s
}

// KeyFor computes the deduplication key for a connection.
func KeyFor(c model.Connection) ConnKey {
	app := c.Executable
	if app == "" {
		if c.NoAccess {
			app = fmt.Sprintf("sin acceso:%d", c.PID)
		} else {
			app = c.AppName
		}
	}
	return ConnKey{
		App:        app,
		RemoteIP:   c.RemoteIP,
		RemotePort: c.RemotePort,
	}
}

// UpsertConnections merges polled connections into the store, preserving existing hostnames,
// probe results, and client capabilities. Returns newly added keys.
func (s *Store) UpsertConnections(polled []model.Connection) []ConnKey {
	s.mu.Lock()
	defer s.mu.Unlock()

	var added []ConnKey
	changed := false

	for _, incoming := range polled {
		key := KeyFor(incoming)
		existing, ok := s.conns[key]
		if !ok {
			c := incoming
			if c.Client.Support == "" {
				c.Client = model.ClientCapability{
					Support: model.ClientDesconocido,
					Source:  "sin datos",
				}
			}
			recalculateLocked(&c)
			s.conns[key] = &c
			added = append(added, key)
			changed = true
			continue
		}

		// Update dynamic observation fields while preserving enrichment.
		if existing.Active != incoming.Active ||
			!existing.LastSeen.Equal(incoming.LastSeen) ||
			existing.PID != incoming.PID ||
			(existing.Executable == "" && incoming.Executable != "") {
			existing.Active = incoming.Active
			existing.LastSeen = incoming.LastSeen
			existing.PID = incoming.PID
			if existing.Executable == "" && incoming.Executable != "" {
				existing.Executable = incoming.Executable
			}
			if !incoming.FirstSeen.IsZero() && (existing.FirstSeen.IsZero() || incoming.FirstSeen.Before(existing.FirstSeen)) {
				existing.FirstSeen = incoming.FirstSeen
			}
			changed = true
		}
		if existing.Hostname == "" && incoming.Hostname != "" {
			existing.Hostname = incoming.Hostname
			existing.NameSource = incoming.NameSource
			existing.NameConfidence = incoming.NameConfidence
			changed = true
		}
		if incoming.Probe != nil {
			p := *incoming.Probe
			existing.Probe = &p
			recalculateLocked(existing)
			changed = true
		}
		if incoming.Client.Support != "" && incoming.Client.Support != model.ClientDesconocido {
			existing.Client = incoming.Client
			recalculateLocked(existing)
			changed = true
		}
	}

	if changed {
		s.scheduleNotifyLocked()
	}
	return added
}

// SetHostname attaches a resolved hostname to all connections targeting ip when it improves
// on the existing source (dns-cache > ptr > certificado).
func (s *Store) SetHostname(ip string, resolved names.ResolvedName) {
	if strings.TrimSpace(resolved.Hostname) == "" {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	changed := false
	for _, c := range s.conns {
		if c.RemoteIP != ip {
			continue
		}
		if shouldReplaceName(c.NameSource, resolved.Source) || c.Hostname == "" {
			if c.Hostname != resolved.Hostname || c.NameSource != resolved.Source || c.NameConfidence != resolved.Confidence {
				c.Hostname = resolved.Hostname
				c.NameSource = resolved.Source
				c.NameConfidence = resolved.Confidence
				changed = true
			}
		}
	}
	if changed {
		s.scheduleNotifyLocked()
	}
}

// SetProbeResult records a probe result for all connections to (ip, port), applying
// certificate hostname fallback when no DNS/PTR hostname exists, and recalculates verdicts.
func (s *Store) SetProbeResult(ip string, port uint16, res model.ProbeResult) {
	s.mu.Lock()
	defer s.mu.Unlock()

	changed := false
	for _, c := range s.conns {
		if c.RemoteIP != ip || c.RemotePort != port {
			continue
		}
		copied := res
		c.Probe = &copied

		// Certificate SAN/CN fallback when no DNS/PTR name is present (task 4.5).
		if c.Hostname == "" && res.Certificate != nil {
			if certName := names.FromCertificate(res.Certificate); certName.Hostname != "" {
				c.Hostname = certName.Hostname
				c.NameSource = certName.Source
				c.NameConfidence = certName.Confidence
			}
		}

		recalculateLocked(c)
		changed = true
	}
	if changed {
		s.scheduleNotifyLocked()
	}
}

// SetClientCapability updates client capability for matching connections and recalculates verdicts.
func (s *Store) SetClientCapability(exePath, appName, protocol string, cap model.ClientCapability) {
	s.mu.Lock()
	defer s.mu.Unlock()

	proto := strings.ToLower(strings.TrimSpace(protocol))
	changed := false
	for _, c := range s.conns {
		matchedApp := (exePath != "" && c.Executable == exePath) || (exePath == "" && c.AppName == appName)
		if !matchedApp {
			continue
		}
		if proto != "" && c.Probe != nil && c.Probe.Protocol != "" && !strings.EqualFold(c.Probe.Protocol, proto) {
			continue
		}
		c.Client = cap
		recalculateLocked(c)
		changed = true
	}
	if changed {
		s.scheduleNotifyLocked()
	}
}

// Snapshot returns a point-in-time copy of all connections, aggregated apps, and summary metrics.
func (s *Store) Snapshot() model.Snapshot {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.snapshotLocked()
}

// Subscribe registers a listener for debounced Snapshot updates.
// Call the returned unsubscribe function when done.
func (s *Store) Subscribe() (<-chan model.Snapshot, func()) {
	s.mu.Lock()
	defer s.mu.Unlock()

	ch := make(chan model.Snapshot, 1)
	if s.closed {
		close(ch)
		return ch, func() {}
	}
	id := s.nextSubID
	s.nextSubID++
	s.subscribers[id] = ch

	return ch, func() {
		s.mu.Lock()
		if sub, ok := s.subscribers[id]; ok {
			delete(s.subscribers, id)
			close(sub)
		}
		s.mu.Unlock()
	}
}

// Close stops any pending debounce timer and closes all subscriber channels.
func (s *Store) Close() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return
	}
	s.closed = true
	if s.timer != nil {
		s.timer.Stop()
		s.timer = nil
	}
	for id, ch := range s.subscribers {
		delete(s.subscribers, id)
		close(ch)
	}
}

func (s *Store) scheduleNotifyLocked() {
	if s.closed {
		return
	}
	s.dirty = true
	if s.timer != nil {
		// A timer is already scheduled for this debounce window.
		return
	}
	s.timer = time.AfterFunc(s.debounce, s.flushNotify)
}

func (s *Store) flushNotify() {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return
	}
	s.timer = nil
	if !s.dirty {
		s.mu.Unlock()
		return
	}
	s.dirty = false
	snap := s.snapshotLocked()
	subs := make([]chan model.Snapshot, 0, len(s.subscribers))
	for _, ch := range s.subscribers {
		subs = append(subs, ch)
	}
	s.mu.Unlock()

	for _, ch := range subs {
		// Non-blocking latest-wins delivery so slow SSE clients never block the store.
		select {
		case ch <- snap:
		default:
			select {
			case <-ch:
			default:
			}
			select {
			case ch <- snap:
			default:
			}
		}
	}
}

func (s *Store) snapshotLocked() model.Snapshot {
	conns := make([]model.Connection, 0, len(s.conns))
	for _, c := range s.conns {
		copied := *c
		if c.Probe != nil {
			p := *c.Probe
			if c.Probe.Certificate != nil {
				cert := *c.Probe.Certificate
				if len(c.Probe.Certificate.DNSNames) > 0 {
					cert.DNSNames = append([]string(nil), c.Probe.Certificate.DNSNames...)
				}
				p.Certificate = &cert
			}
			if len(c.Probe.SSHKEXAlgorithms) > 0 {
				p.SSHKEXAlgorithms = append([]string(nil), c.Probe.SSHKEXAlgorithms...)
			}
			if len(c.Probe.SSHHostKeyAlgorithms) > 0 {
				p.SSHHostKeyAlgorithms = append([]string(nil), c.Probe.SSHHostKeyAlgorithms...)
			}
			copied.Probe = &p
		}
		conns = append(conns, copied)
	}

	sort.Slice(conns, func(i, j int) bool {
		si, sj := model.Severity(conns[i].Verdict), model.Severity(conns[j].Verdict)
		if si != sj {
			return si < sj
		}
		if conns[i].AppName != conns[j].AppName {
			return conns[i].AppName < conns[j].AppName
		}
		if conns[i].RemoteIP != conns[j].RemoteIP {
			return conns[i].RemoteIP < conns[j].RemoteIP
		}
		return conns[i].RemotePort < conns[j].RemotePort
	})

	apps := model.AggregateApps(conns)
	return model.Snapshot{
		GeneratedAt: s.now().UTC(),
		Summary:     model.ComputeSummary(apps, conns),
		Apps:        apps,
		Connections: conns,
	}
}

func recalculateLocked(c *model.Connection) {
	var serverState model.ServerState
	var serverReason string

	if c.Probe == nil || c.Probe.Pending {
		serverState = model.ServerStateDesconocido
		serverReason = "sondeo pendiente"
	} else {
		serverState, serverReason = model.ClassifyServer(*c.Probe)
		c.Probe.ServerState = serverState
		if serverReason != "" {
			c.Probe.Reason = serverReason
		}
	}

	clientSupport := c.Client.Support
	if clientSupport == "" {
		clientSupport = model.ClientDesconocido
	}

	c.Verdict, c.VerdictReason = model.CombineWithReason(serverState, serverReason, clientSupport)
	c.VerdictLabel = c.Verdict.Label()

	displayApp := c.AppName
	if c.Client.AppName != "" {
		displayApp = c.Client.AppName
	}
	c.Action = model.RecommendedAction(c.Verdict, displayApp, c.Client.MinVersion, c.VerdictReason)
}

func nameSourceRank(src model.NameSource) int {
	switch src {
	case model.NameSourceDNSCache:
		return 3
	case model.NameSourcePTR:
		return 2
	case model.NameSourceCertificado:
		return 1
	default:
		return 0
	}
}

func shouldReplaceName(current, next model.NameSource) bool {
	return nameSourceRank(next) >= nameSourceRank(current)
}
