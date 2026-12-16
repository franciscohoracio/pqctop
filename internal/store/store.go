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

// UnattributedAppLabel is used when a captured handshake cannot be matched to any process within 30s.
const UnattributedAppLabel = "sin atribuir"

// ConnKey uniquely identifies an (app, host, port, transport) entry in the session store.
type ConnKey struct {
	App        string
	RemoteIP   string
	RemotePort uint16
	Transport  string
}

type obsClientKey struct {
	app   string
	proto string
}

type obsClientStats struct {
	handshakes int
	offeredPQC bool
}

// Store owns the in-memory session inventory, recalculates verdicts via model pure functions,
// aggregates observed client capabilities, and publishes debounced snapshots to subscribers.
type Store struct {
	debounce time.Duration
	now      func() time.Time

	mu                  sync.RWMutex
	conns               map[ConnKey]*model.Connection
	obsClientCaps       map[obsClientKey]*obsClientStats
	observedSNIByIP     map[string]string
	captureStatus       model.CaptureStatus
	captureStatusGetter func() model.CaptureStatus
	// captureHistory records the session's capture periods for export provenance;
	// captureClosedActive accumulates closed periods even after old ones are trimmed.
	captureHistory      model.CaptureHistory
	captureClosedActive time.Duration
	subscribers         map[int]chan model.Snapshot
	nextSubID           int
	timer               *time.Timer
	dirty               bool
	closed              bool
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
		debounce:        DefaultDebounce,
		now:             time.Now,
		conns:           make(map[ConnKey]*model.Connection),
		obsClientCaps:   make(map[obsClientKey]*obsClientStats),
		observedSNIByIP: make(map[string]string),
		captureStatus: model.CaptureStatus{
			State: model.CaptureStateDesactivada,
		},
		subscribers: make(map[int]chan model.Snapshot),
	}
	for _, opt := range opts {
		opt(s)
	}
	return s
}

func normalizeTransport(t string) string {
	switch strings.ToLower(strings.TrimSpace(t)) {
	case "quic", "udp":
		return model.TransportQUIC
	default:
		return model.TransportTCP
	}
}

func appIdentity(exe, appName string, noAccess bool, pid int32) string {
	if exe != "" {
		return exe
	}
	if noAccess {
		return fmt.Sprintf("sin acceso:%d", pid)
	}
	return appName
}

// KeyFor computes the deduplication key for a connection.
func KeyFor(c model.Connection) ConnKey {
	return ConnKey{
		App:        appIdentity(c.Executable, c.AppName, c.NoAccess, c.PID),
		RemoteIP:   c.RemoteIP,
		RemotePort: c.RemotePort,
		Transport:  normalizeTransport(c.Transport),
	}
}

// SetCaptureStatus updates the passive capture status included in snapshots.
func (s *Store) SetCaptureStatus(st model.CaptureStatus) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if st.State == "" {
		st.State = model.CaptureStateDesactivada
	}
	s.captureStatus = st
	s.recordCaptureTransitionLocked(st)
	s.scheduleNotifyLocked()
}

// recordCaptureTransitionLocked keeps the session capture history (design D1): entering
// "activa" opens a period, leaving it closes the period, and "no-disponible" keeps its
// reason. Repeated "activa" updates (metrics, CPU warning) only refresh the interfaces.
func (s *Store) recordCaptureTransitionLocked(st model.CaptureStatus) {
	h := &s.captureHistory
	var open *model.CapturePeriod
	if n := len(h.Periods); n > 0 && h.Periods[n-1].End == nil {
		open = &h.Periods[n-1]
	}
	now := s.now().UTC()

	if st.State == model.CaptureStateActiva {
		h.EverActive = true
		if open != nil {
			if len(st.Interfaces) > 0 {
				open.Interfaces = append([]string(nil), st.Interfaces...)
			}
			return
		}
		h.Periods = append(h.Periods, model.CapturePeriod{
			Start:      now,
			Interfaces: append([]string(nil), st.Interfaces...),
		})
		if over := len(h.Periods) - model.MaxCapturePeriods; over > 0 {
			h.Periods = append([]model.CapturePeriod(nil), h.Periods[over:]...)
		}
		return
	}

	if open != nil {
		end := now
		open.End = &end
		if d := end.Sub(open.Start); d > 0 {
			s.captureClosedActive += d
		}
	}
	if st.State == model.CaptureStateNoDisponible && st.Reason != "" {
		h.LastUnavailableReason = st.Reason
	}
}

func (s *Store) captureHistoryCopyLocked() model.CaptureHistory {
	h := s.captureHistory
	if len(h.Periods) > 0 {
		h.Periods = make([]model.CapturePeriod, len(s.captureHistory.Periods))
		for i, p := range s.captureHistory.Periods {
			cp := p
			if p.End != nil {
				end := *p.End
				cp.End = &end
			}
			cp.Interfaces = append([]string(nil), p.Interfaces...)
			h.Periods[i] = cp
		}
	}
	return h
}

// SetCaptureStatusProvider registers a live status getter used when constructing snapshots
// so fast-changing metrics (packets_per_sec, dropped) are always up to date without SSE churn.
func (s *Store) SetCaptureStatusProvider(fn func() model.CaptureStatus) {
	s.mu.Lock()
	s.captureStatusGetter = fn
	s.mu.Unlock()
}

// CaptureStatus returns the current capture status stored in the session.
func (s *Store) CaptureStatus() model.CaptureStatus {
	s.mu.RLock()
	getter := s.captureStatusGetter
	st := s.captureStatus
	s.mu.RUnlock()
	if getter != nil {
		return getter()
	}
	return st
}

// UpsertConnections merges polled connections into the store, preserving existing hostnames,
// probe results, observations, and client capabilities. Returns newly added keys.
func (s *Store) UpsertConnections(polled []model.Connection) []ConnKey {
	s.mu.Lock()
	defer s.mu.Unlock()

	var added []ConnKey
	changed := false

	for _, incoming := range polled {
		incoming.Transport = normalizeTransport(incoming.Transport)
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
			// Apply IP-level observed SNI fallback only if this connection has no hostname yet.
			if c.Hostname == "" {
				if sni, has := s.observedSNIByIP[c.RemoteIP]; has && sni != "" {
					c.Hostname = sni
					c.NameSource = model.NameSourceSNIObservado
					c.NameConfidence = model.NameConfidenceAlta
				}
			}
			// Apply observed client capability if already recorded for this app+protocol.
			s.applyObservedClientLocked(&c, inferConnProtocol(&c))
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
			(incoming.LocalPort != 0 && existing.LocalPort != incoming.LocalPort) ||
			(existing.Executable == "" && incoming.Executable != "") {
			existing.Active = incoming.Active
			existing.LastSeen = incoming.LastSeen
			existing.PID = incoming.PID
			if incoming.LocalPort != 0 {
				existing.LocalPort = incoming.LocalPort
			}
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
			if existing.Client.Confidence != model.ClientConfidenceObservada {
				existing.Client = incoming.Client
				recalculateLocked(existing)
				changed = true
			}
		}
	}

	if changed {
		s.scheduleNotifyLocked()
	}
	return added
}

// RecordObservation attaches a passive handshake observation to a connection (creating it if
// needed, e.g. for short-lived connections, Windows QUIC flows, or "sin atribuir" flows),
// updates per-connection SNI (with ECH handling) and per-(app, protocol) observed client
// capability, and recalculates verdicts using model.Decide.
func (s *Store) RecordObservation(connTemplate model.Connection, obs model.Observation) ConnKey {
	s.mu.Lock()
	defer s.mu.Unlock()

	if connTemplate.Transport == "" {
		connTemplate.Transport = obs.Transport
	}
	connTemplate.Transport = normalizeTransport(connTemplate.Transport)
	if obs.Transport == "" {
		obs.Transport = connTemplate.Transport
	}
	if obs.ObservedAt.IsZero() {
		obs.ObservedAt = s.now().UTC()
	}
	obs.SNI = names.NormalizeObservedSNI(obs.SNI)

	key := KeyFor(connTemplate)
	c, exists := s.conns[key]
	if !exists {
		cp := connTemplate
		if cp.FirstSeen.IsZero() {
			cp.FirstSeen = obs.ObservedAt
		}
		if cp.LastSeen.IsZero() {
			cp.LastSeen = obs.ObservedAt
		}
		if cp.Client.Support == "" {
			cp.Client = model.ClientCapability{
				Support: model.ClientDesconocido,
				Source:  "sin datos",
			}
		}
		s.conns[key] = &cp
		c = &cp
	} else {
		if obs.ObservedAt.After(c.LastSeen) {
			c.LastSeen = obs.ObservedAt
		}
		if connTemplate.LocalPort != 0 {
			c.LocalPort = connTemplate.LocalPort
		}
		if c.PID == 0 && connTemplate.PID != 0 {
			c.PID = connTemplate.PID
		}
		if c.Executable == "" && connTemplate.Executable != "" {
			c.Executable = connTemplate.Executable
		}
	}

	c.ObservedHandshakes++
	obsCopy := cloneObservation(obs)
	// Preserve a complete observation over a later partial timeout.
	if !obsCopy.Partial || c.Observation == nil || c.Observation.Partial {
		c.Observation = &obsCopy
	}

	// SNI assignment per design D6 & spec passive-capture/connection-discovery:
	// - Assigned specifically to this connection with source sni-observado (alta), marking ECH.
	// - For other connections on the same IP, only used as a candidate when they have no hostname.
	if sni := obs.SNI; sni != "" {
		if obs.ECH {
			// ECH outer SNI is marked as the ECH front name, not the real inner service name.
			c.ECHFront = true
			if c.Hostname == "" || c.NameSource != model.NameSourceSNIObservado {
				c.Hostname = sni
				c.NameSource = model.NameSourceSNIObservado
				c.NameConfidence = model.NameConfidenceAlta
			}
		} else {
			c.ECHFront = false
			c.Hostname = sni
			c.NameSource = model.NameSourceSNIObservado
			c.NameConfidence = model.NameConfidenceAlta
			if _, has := s.observedSNIByIP[c.RemoteIP]; !has {
				s.observedSNIByIP[c.RemoteIP] = sni
			}
			for _, other := range s.conns {
				if other != c && other.RemoteIP == c.RemoteIP && other.Hostname == "" {
					other.Hostname = sni
					other.NameSource = model.NameSourceSNIObservado
					other.NameConfidence = model.NameConfidenceAlta
				}
			}
		}
	}

	// Aggregate observed client capability per (executable/app, protocol), where QUIC counts as TLS.
	proto := obsProtocol(obs, c)
	if c.AppName != UnattributedAppLabel && proto != "" {
		appKey := appIdentity(c.Executable, c.AppName, c.NoAccess, c.PID)
		ck := obsClientKey{app: appKey, proto: proto}
		st, ok := s.obsClientCaps[ck]
		if !ok {
			st = &obsClientStats{}
			s.obsClientCaps[ck] = st
		}
		st.handshakes++
		if obs.ClientOfferedPQC {
			st.offeredPQC = true
		}
		// Update all connections belonging to this (app, proto) so observed capability overrides estimates.
		for _, other := range s.conns {
			if appIdentity(other.Executable, other.AppName, other.NoAccess, other.PID) == appKey &&
				inferConnProtocol(other) == proto {
				s.applyObservedClientLocked(other, proto)
				recalculateLocked(other)
			}
		}
	}

	recalculateLocked(c)
	s.scheduleNotifyLocked()
	return key
}

// GetConnection returns a copy of the connection stored under key, if present.
func (s *Store) GetConnection(key ConnKey) (model.Connection, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	key.Transport = normalizeTransport(key.Transport)
	c, ok := s.conns[key]
	if !ok {
		return model.Connection{}, false
	}
	return cloneConnection(c), true
}

// SetHostname attaches a resolved hostname to all connections targeting ip when it improves
// on the existing source (sni-observado > dns-cache > ptr > certificado).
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

// SetDestinationHostname assigns hostname to the connections of one destination
// (IP, port, transport) only where the given source wins by precedence. It is used to
// propagate a user-provided name to new connections to the same destination.
func (s *Store) SetDestinationHostname(ip string, port uint16, transport, hostname string, source model.NameSource, confidence model.NameConfidence) {
	name := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(hostname), "."))
	if name == "" {
		return
	}
	targetTransport := normalizeTransport(transport)
	s.mu.Lock()
	defer s.mu.Unlock()

	changed := false
	for _, c := range s.conns {
		if c.RemoteIP != ip || c.RemotePort != port || normalizeTransport(c.Transport) != targetTransport {
			continue
		}
		if c.Hostname != "" && !shouldReplaceName(c.NameSource, source) {
			continue
		}
		if c.Hostname != name || c.NameSource != source || c.NameConfidence != confidence {
			c.Hostname = name
			c.NameSource = source
			c.NameConfidence = confidence
			changed = true
		}
	}
	if changed {
		s.scheduleNotifyLocked()
	}
}

// ApplyProbeToDestination atomically applies hostname and a successful probe result to the
// connections of one destination (IP, port, transport), only where the user source wins by
// precedence. Connections with a better name (observed SNI or DNS) keep their name and probe.
// It returns whether any connection was updated.
func (s *Store) ApplyProbeToDestination(ip string, port uint16, transport, hostname string, res model.ProbeResult) bool {
	name := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(hostname), "."))
	if name == "" {
		return false
	}
	state, _ := model.ClassifyServer(res)
	if state != model.ServerStatePQC && state != model.ServerStateClasico && state != model.ServerStateLegacy {
		return false
	}
	targetTransport := normalizeTransport(transport)
	if res.Transport == "" {
		res.Transport = targetTransport
	}
	confidence := model.NameConfidenceAproximada
	if res.Certificate != nil && res.Certificate.Valid {
		confidence = model.NameConfidenceAlta
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	changed := false
	for _, c := range s.conns {
		if c.RemoteIP != ip || c.RemotePort != port || normalizeTransport(c.Transport) != targetTransport {
			continue
		}
		if c.Hostname != "" && !shouldReplaceName(c.NameSource, model.NameSourceUsuario) {
			continue
		}
		c.Hostname = name
		c.NameSource = model.NameSourceUsuario
		c.NameConfidence = confidence
		applyProbeLocked(c, res)
		changed = true
	}
	if changed {
		s.scheduleNotifyLocked()
	}
	return changed
}

// SetProbeResult records a probe result for all connections to (ip, port) matching res.Transport
// (defaulting to tcp when empty), applying certificate hostname fallback when no hostname exists,
// and recalculates verdicts.
func (s *Store) SetProbeResult(ip string, port uint16, res model.ProbeResult) {
	s.mu.Lock()
	defer s.mu.Unlock()

	targetTransport := normalizeTransport(res.Transport)
	if res.Transport == "" {
		res.Transport = targetTransport
	}

	changed := false
	for _, c := range s.conns {
		if c.RemoteIP != ip || c.RemotePort != port || normalizeTransport(c.Transport) != targetTransport {
			continue
		}
		applyProbeLocked(c, res)
		changed = true
	}
	if changed {
		s.scheduleNotifyLocked()
	}
}

// SetProbeResultForConn records a probe result specifically for the connection identified by key
// (e.g. a downgrade-confirmation probe targeted at a specific connection's observed SNI).
func (s *Store) SetProbeResultForConn(key ConnKey, res model.ProbeResult) {
	s.mu.Lock()
	defer s.mu.Unlock()

	key.Transport = normalizeTransport(key.Transport)
	if res.Transport == "" {
		res.Transport = key.Transport
	}
	c, ok := s.conns[key]
	if !ok {
		return
	}
	applyProbeLocked(c, res)
	s.scheduleNotifyLocked()
}

func applyProbeLocked(c *model.Connection, res model.ProbeResult) {
	copied := res
	c.Probe = &copied

	// Certificate SAN/CN fallback when no higher-priority name is present.
	if c.Hostname == "" && res.Certificate != nil {
		if certName := names.FromCertificate(res.Certificate); certName.Hostname != "" {
			c.Hostname = certName.Hostname
			c.NameSource = certName.Source
			c.NameConfidence = certName.Confidence
		}
	}

	recalculateLocked(c)
}

// SetClientCapability updates estimated client capability for matching connections and recalculates
// verdicts. If an observed client capability exists for (app, protocol), it retains priority while
// merging app metadata (AppName, Version, MinVersion, SourceURL).
func (s *Store) SetClientCapability(exePath, appName, protocol string, cap model.ClientCapability) {
	s.mu.Lock()
	defer s.mu.Unlock()

	proto := normalizeClientProto(protocol)
	changed := false
	for _, c := range s.conns {
		matchedApp := (exePath != "" && c.Executable == exePath) || (exePath == "" && c.AppName == appName)
		if !matchedApp {
			continue
		}
		if proto != "" && inferConnProtocol(c) != proto {
			continue
		}
		if c.Client.Confidence == model.ClientConfidenceObservada {
			// Observed capability has priority over estimates; preserve observed support/source
			// while enriching metadata (AppName, Version, MinVersion, SourceURL) if missing.
			merged := c.Client
			if merged.AppName == "" && cap.AppName != "" {
				merged.AppName = cap.AppName
			}
			if merged.Version == "" && cap.Version != "" {
				merged.Version = cap.Version
			}
			if merged.MinVersion == "" && cap.MinVersion != "" {
				merged.MinVersion = cap.MinVersion
			}
			if merged.SourceURL == "" && cap.SourceURL != "" {
				merged.SourceURL = cap.SourceURL
			}
			if merged.Runtime == "" && cap.Runtime != "" {
				merged.Runtime = cap.Runtime
			}
			if merged.RuntimeVersion == "" && cap.RuntimeVersion != "" {
				merged.RuntimeVersion = cap.RuntimeVersion
			}
			if merged.RuntimeMinVersion == "" && cap.RuntimeMinVersion != "" {
				merged.RuntimeMinVersion = cap.RuntimeMinVersion
			}
			c.Client = merged
		} else {
			c.Client = cap
		}
		recalculateLocked(c)
		changed = true
	}
	if changed {
		s.scheduleNotifyLocked()
	}
}

func (s *Store) applyObservedClientLocked(c *model.Connection, proto string) {
	if c.AppName == UnattributedAppLabel || proto == "" {
		return
	}
	appKey := appIdentity(c.Executable, c.AppName, c.NoAccess, c.PID)
	stats, ok := s.obsClientCaps[obsClientKey{app: appKey, proto: proto}]
	if !ok || stats.handshakes == 0 {
		return
	}

	support := model.ClientNoSoporta
	if stats.offeredPQC {
		support = model.ClientSoporta
	}
	label := fmt.Sprintf("observado (%d handshakes)", stats.handshakes)
	if stats.handshakes == 1 {
		label = "observado (1 handshake)"
	}
	prev := c.Client
	c.Client = model.ClientCapability{
		Protocol:          proto,
		Support:           support,
		Confidence:        model.ClientConfidenceObservada,
		Source:            label,
		SourceURL:         prev.SourceURL,
		AppName:           prev.AppName,
		Version:           prev.Version,
		MinVersion:        prev.MinVersion,
		Runtime:           prev.Runtime,
		RuntimeVersion:    prev.RuntimeVersion,
		RuntimeMinVersion: prev.RuntimeMinVersion,
		Algorithm:         prev.Algorithm,
	}
}

// Snapshot returns a point-in-time copy of all connections, aggregated apps, capture status,
// and summary metrics.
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
		conns = append(conns, cloneConnection(c))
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
		if conns[i].RemotePort != conns[j].RemotePort {
			return conns[i].RemotePort < conns[j].RemotePort
		}
		return conns[i].Transport < conns[j].Transport
	})

	capCopy := s.captureStatus
	if s.captureStatusGetter != nil {
		capCopy = s.captureStatusGetter()
	}
	if len(capCopy.Interfaces) > 0 {
		capCopy.Interfaces = append([]string(nil), capCopy.Interfaces...)
	}

	apps := model.AggregateApps(conns)
	generatedAt := s.now().UTC()
	return model.Snapshot{
		GeneratedAt: generatedAt,
		Capture:     capCopy,
		Provenance:  model.ComputeProvenance(conns, s.captureHistoryCopyLocked(), s.captureClosedActive, generatedAt),
		Summary:     model.ComputeSummary(apps, conns),
		Apps:        apps,
		Connections: conns,
	}
}

func cloneConnection(c *model.Connection) model.Connection {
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
	if c.Observation != nil {
		o := cloneObservation(*c.Observation)
		copied.Observation = &o
	}
	return copied
}

func cloneObservation(o model.Observation) model.Observation {
	cp := o
	if len(o.OfferedGroups) > 0 {
		cp.OfferedGroups = append([]string(nil), o.OfferedGroups...)
	}
	if len(o.KeyShareGroups) > 0 {
		cp.KeyShareGroups = append([]string(nil), o.KeyShareGroups...)
	}
	if len(o.SSHClientKEX) > 0 {
		cp.SSHClientKEX = append([]string(nil), o.SSHClientKEX...)
	}
	if len(o.SSHServerKEX) > 0 {
		cp.SSHServerKEX = append([]string(nil), o.SSHServerKEX...)
	}
	return cp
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

	probeForDecision := c.Probe
	if probeForDecision == nil {
		probeForDecision = &model.ProbeResult{ServerState: serverState, Reason: serverReason}
	}

	c.Verdict, c.Evidence, c.VerdictReason = model.Decide(serverState, c.Client, c.Observation, probeForDecision)
	c.VerdictLabel = c.Verdict.LabelWithEvidence(c.Evidence)
	if c.Verdict == model.VerdictIndeterminado {
		c.IndeterminateCause = model.IndeterminateCauseOf(c.Probe)
	} else {
		c.IndeterminateCause = ""
	}

	displayApp := c.AppName
	if c.Client.AppName != "" {
		displayApp = c.Client.AppName
	}
	c.Action = model.RecommendedActionForClient(c.Verdict, c.Evidence, displayApp, c.Client, c.IndeterminateCause, c.VerdictReason)
}

func inferConnProtocol(c *model.Connection) string {
	if c.Probe != nil && c.Probe.Protocol != "" {
		return normalizeClientProto(c.Probe.Protocol)
	}
	if c.Observation != nil && c.Observation.Protocol != "" {
		return normalizeClientProto(c.Observation.Protocol)
	}
	if c.RemotePort == 22 && normalizeTransport(c.Transport) == model.TransportTCP {
		return "ssh"
	}
	return "tls"
}

func obsProtocol(obs model.Observation, c *model.Connection) string {
	if obs.Protocol != "" {
		return normalizeClientProto(obs.Protocol)
	}
	return inferConnProtocol(c)
}

func normalizeClientProto(proto string) string {
	p := strings.ToLower(strings.TrimSpace(proto))
	if p == "quic" {
		return "tls"
	}
	return p
}

func nameSourceRank(src model.NameSource) int {
	switch src {
	case model.NameSourceSNIObservado:
		return 6
	case model.NameSourceDNSObservado:
		return 5
	case model.NameSourceUsuario:
		return 4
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

// shouldReplaceName reports whether a name from source next may replace one from current.
// Equal ranks replace (fresher data wins), except between two observed DNS answers: an IP
// shared by many names (CDNs, Google front ends) would otherwise rename an existing connection
// every time any other domain resolving to that IP is looked up.
func shouldReplaceName(current, next model.NameSource) bool {
	if current == model.NameSourceDNSObservado && next == model.NameSourceDNSObservado {
		return false
	}
	return nameSourceRank(next) >= nameSourceRank(current)
}
