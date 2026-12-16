package main

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"pqc-monitor/internal/capture"
	"pqc-monitor/internal/clientcap"
	"pqc-monitor/internal/model"
	"pqc-monitor/internal/names"
	"pqc-monitor/internal/probe"
	"pqc-monitor/internal/sockets"
	"pqc-monitor/internal/store"
)

const defaultPendingAttrTimeout = 30 * time.Second

type destKey struct {
	ip        string
	port      uint16
	transport string
}

type appProtoKey struct {
	exe   string
	app   string
	proto string
}

type userNameEntry struct {
	name       string
	confidence model.NameConfidence
}

type pendingObservation struct {
	obs        capture.CapturedObservation
	receivedAt time.Time
}

// coordinator wires sockets.Poller, names.Resolver, probe.Scheduler, clientcap.Detector,
// and optional capture.Manager into store.Store.
type coordinator struct {
	poller         *sockets.Poller
	resolver       *names.Resolver
	sched          *probe.Scheduler
	detector       *clientcap.Detector
	st             *store.Store
	captureMgr     *capture.Manager
	now            func() time.Time
	pendingTimeout time.Duration

	mu          sync.Mutex
	inFlightDst map[destKey]struct{}
	userNames   map[destKey]userNameEntry
	pendingObs  []pendingObservation
	obsLoopOnce sync.Once
	capCancel   context.CancelFunc
	capWG       sync.WaitGroup

	// pollMu serializes "list sockets + upsert into the store" so that a slow, older listing
	// can never overwrite a newer one (which would flip connections' Active flags back).
	pollMu sync.Mutex
	// bgPolling / bgEnriching keep runBackground from stacking work: a tick is skipped while
	// the previous listing is still running, and enrichment (names, probes, client
	// capability) runs at most once at a time, always on the latest listing.
	bgPolling   atomic.Bool
	bgEnriching atomic.Bool

	// dnsMu orders "apply a captured DNS answer" against "capture stopped, forget observed
	// names", so an answer still in flight when capture stops cannot outlive the clear.
	dnsMu sync.Mutex
}

func newCoordinator(
	poller *sockets.Poller,
	resolver *names.Resolver,
	sched *probe.Scheduler,
	detector *clientcap.Detector,
	st *store.Store,
) *coordinator {
	return &coordinator{
		poller:         poller,
		resolver:       resolver,
		sched:          sched,
		detector:       detector,
		st:             st,
		now:            time.Now,
		pendingTimeout: defaultPendingAttrTimeout,
		inFlightDst:    make(map[destKey]struct{}),
		userNames:      make(map[destKey]userNameEntry),
	}
}

func (c *coordinator) withCapture(mgr *capture.Manager) *coordinator {
	c.captureMgr = mgr
	if mgr != nil && c.st != nil {
		mgr.OnStatus(func(st model.CaptureStatus) {
			c.st.SetCaptureStatus(st)
		})
		c.st.SetCaptureStatusProvider(mgr.Status)
		c.st.SetCaptureStatus(mgr.Status())
	}
	return c
}

// SetCapture enables or disables passive handshake capture for this session.
func (c *coordinator) SetCapture(ctx context.Context, enabled bool) model.CaptureStatus {
	if c.captureMgr == nil {
		st := model.CaptureStatus{
			State:  model.CaptureStateNoDisponible,
			Reason: "gestor de captura no configurado",
		}
		if c.st != nil {
			c.st.SetCaptureStatus(st)
		}
		return st
	}
	if !enabled {
		st := c.captureMgr.Stop()
		c.clearObservedNames()
		if c.st != nil {
			c.st.SetCaptureStatus(st)
		}
		return st
	}
	st := c.captureMgr.Start(ctx)
	if c.st != nil {
		c.st.SetCaptureStatus(st)
	}
	if st.State == model.CaptureStateActiva {
		c.startObservationLoop(ctx)
	}
	return st
}

// CaptureStatus returns the current passive capture status.
func (c *coordinator) CaptureStatus() model.CaptureStatus {
	if c.captureMgr != nil {
		return c.captureMgr.Status()
	}
	if c.st != nil {
		return c.st.CaptureStatus()
	}
	return model.CaptureStatus{State: model.CaptureStateDesactivada}
}

// CheckCaptureReadiness runs a read-only OS capture readiness check without elevating privileges.
func (c *coordinator) CheckCaptureReadiness() model.CapturePreflight {
	if c.captureMgr != nil {
		return c.captureMgr.Preflight()
	}
	return capture.CheckPreflight()
}

func (c *coordinator) startObservationLoop(ctx context.Context) {
	if c.captureMgr == nil {
		return
	}
	c.obsLoopOnce.Do(func() {
		loopCtx, cancel := context.WithCancel(ctx)
		c.mu.Lock()
		c.capCancel = cancel
		c.mu.Unlock()
		c.capWG.Add(1)
		go func() {
			defer c.capWG.Done()
			c.runObservationLoop(loopCtx)
		}()
	})
}

func (c *coordinator) stopCaptureLoop() {
	c.mu.Lock()
	cancel := c.capCancel
	c.capCancel = nil
	c.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	if c.captureMgr != nil {
		c.captureMgr.Stop()
	}
	c.capWG.Wait()
	c.clearObservedNames()
}

// clearObservedNames forgets every IP -> name association learned from captured DNS answers.
// Names already applied to connections in the store stay: they named real connections.
func (c *coordinator) clearObservedNames() {
	if c.resolver == nil {
		return
	}
	c.dnsMu.Lock()
	c.resolver.ClearObserved()
	c.dnsMu.Unlock()
}

// handleDNSAnswer records a captured DNS answer for future connections and names the existing
// connections to its addresses. Store.SetHostname only touches connections already in the
// inventory, so names resolved without a connection never reach the snapshot or exports.
func (c *coordinator) handleDNSAnswer(ans capture.DNSAnswer) {
	if c.resolver == nil {
		return
	}
	c.dnsMu.Lock()
	defer c.dnsMu.Unlock()
	if c.captureMgr == nil || c.captureMgr.Status().State != model.CaptureStateActiva {
		return // capture stopped while this answer was queued
	}
	c.resolver.AddObserved(ans.Name, ans.Addrs, ans.ObservedAt)
	if c.st == nil {
		return
	}
	for _, a := range ans.Addrs {
		ip := a.Unmap().String()
		if rn, ok := c.resolver.ObservedName(ip); ok {
			c.st.SetHostname(ip, rn)
		}
	}
}

func (c *coordinator) runObservationLoop(ctx context.Context) {
	tick := time.NewTicker(1 * time.Second)
	defer tick.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case obs, ok := <-c.captureMgr.Observations():
			if !ok {
				return
			}
			c.handleObservation(ctx, obs)
		case ans, ok := <-c.captureMgr.DNSAnswers():
			if !ok {
				return
			}
			c.handleDNSAnswer(ans)
		case <-tick.C:
			c.flushPendingObservations(ctx)
		}
	}
}

// handleObservation attributes a captured handshake observation to its connection/process,
// triggering an immediate poll on miss and queuing up to 30s before recording as "sin atribuir".
func (c *coordinator) handleObservation(ctx context.Context, capObs capture.CapturedObservation) {
	if c.poller != nil {
		if match, ok := c.poller.Lookup(capObs.Flow); ok {
			c.applyAttributedObservation(ctx, match, capObs)
			return
		}
		// Miss: request an immediate out-of-band poll (rate-limited to 1/s inside Poller).
		polled, conns, err := c.poller.RequestPoll(ctx)
		if err == nil && polled && len(conns) > 0 && c.st != nil {
			c.st.UpsertConnections(conns)
		}
		if match, ok := c.poller.Lookup(capObs.Flow); ok {
			c.applyAttributedObservation(ctx, match, capObs)
			return
		}
	}

	c.mu.Lock()
	c.pendingObs = append(c.pendingObs, pendingObservation{
		obs:        capObs,
		receivedAt: c.now(),
	})
	c.mu.Unlock()
}

// flushPendingObservations retries attribution for queued observations and promotes expired
// ones (>= 30s) to the inventory under app "sin atribuir".
func (c *coordinator) flushPendingObservations(ctx context.Context) {
	c.mu.Lock()
	if len(c.pendingObs) == 0 {
		c.mu.Unlock()
		return
	}
	pending := c.pendingObs
	c.pendingObs = nil
	c.mu.Unlock()

	now := c.now()
	var remaining []pendingObservation

	for _, p := range pending {
		if c.poller != nil {
			if match, ok := c.poller.Lookup(p.obs.Flow); ok {
				c.applyAttributedObservation(ctx, match, p.obs)
				continue
			}
		}
		if now.Sub(p.receivedAt) >= c.pendingTimeout {
			unattrib := sockets.FlowMatch{
				AppName:    store.UnattributedAppLabel,
				Transport:  p.obs.Flow.Transport,
				LocalIP:    p.obs.Flow.LocalIP,
				LocalPort:  p.obs.Flow.LocalPort,
				RemoteIP:   p.obs.Flow.RemoteIP,
				RemotePort: p.obs.Flow.RemotePort,
			}
			c.applyAttributedObservation(ctx, unattrib, p.obs)
			continue
		}
		remaining = append(remaining, p)
	}

	if len(remaining) > 0 {
		c.mu.Lock()
		c.pendingObs = append(remaining, c.pendingObs...)
		c.mu.Unlock()
	}
}

func (c *coordinator) applyAttributedObservation(ctx context.Context, match sockets.FlowMatch, capObs capture.CapturedObservation) {
	if c.st == nil {
		return
	}
	tr := normalizeCoordTransport(match.Transport)
	if match.Transport == "" {
		tr = normalizeCoordTransport(capObs.Flow.Transport)
	}
	obsAt := capObs.Observation.ObservedAt
	if obsAt.IsZero() {
		obsAt = c.now().UTC()
	}

	tmpl := model.Connection{
		PID:        match.PID,
		AppName:    match.AppName,
		Executable: match.Executable,
		NoAccess:   match.NoAccess,
		Transport:  tr,
		LocalPort:  match.LocalPort,
		RemoteIP:   match.RemoteIP,
		RemotePort: match.RemotePort,
		Active:     true,
		FirstSeen:  obsAt,
		LastSeen:   obsAt,
	}
	if tmpl.RemoteIP == "" {
		tmpl.RemoteIP = capObs.Flow.RemoteIP
	}
	if tmpl.RemotePort == 0 {
		tmpl.RemotePort = capObs.Flow.RemotePort
	}
	if tmpl.LocalPort == 0 {
		tmpl.LocalPort = capObs.Flow.LocalPort
	}

	connKey := c.st.RecordObservation(tmpl, capObs.Observation)

	// Enrich client app metadata asynchronously (observed support retains priority in store).
	if c.detector != nil && tmpl.AppName != store.UnattributedAppLabel {
		proto := protocolForPortAndTransport(tmpl.RemotePort, tr)
		go func(app, exe, p string) {
			cap := c.detector.Detect(ctx, p, app, exe)
			c.st.SetClientCapability(exe, app, p, cap)
		}(tmpl.AppName, tmpl.Executable, proto)
	}

	if c.sched == nil {
		return
	}

	// Design D7: Confirm possible downgrade by probing the exact IP with the observed SNI and transport.
	if needsDowngradeConfirmation(capObs.Observation) {
		// For ECH, outer SNI is the front name; still valid for connecting to the front.
		sni := names.NormalizeObservedSNI(capObs.Observation.SNI)
		go func(ck store.ConnKey, ip string, port uint16, hostSNI, transport string) {
			probeCtx, cancel := context.WithTimeout(ctx, probe.DefaultTimeout+time.Second)
			defer cancel()
			res := c.sched.ProbeFresh(probeCtx, ip, port, hostSNI, transport)
			c.st.SetProbeResultForConn(ck, res)
		}(connKey, tmpl.RemoteIP, tmpl.RemotePort, sni, tr)
		return
	}

	// If an observed non-ECH SNI arrived for a destination whose previous probe had no SNI or failed SNI,
	// trigger a fresh probe with the observed SNI.
	if sni := names.NormalizeObservedSNI(capObs.Observation.SNI); sni != "" && !capObs.Observation.ECH {
		if existing, ok := c.st.GetConnection(connKey); ok {
			if existing.Probe == nil || existing.Probe.SNIRequired || !strings.EqualFold(existing.Probe.SNI, sni) {
				go func(ck store.ConnKey, ip string, port uint16, hostSNI, transport string) {
					probeCtx, cancel := context.WithTimeout(ctx, probe.DefaultTimeout+time.Second)
					defer cancel()
					res := c.sched.ProbeFresh(probeCtx, ip, port, hostSNI, transport)
					c.st.SetProbeResultForConn(ck, res)
				}(connKey, tmpl.RemoteIP, tmpl.RemotePort, sni, tr)
			}
		}
	}
}

func needsDowngradeConfirmation(obs model.Observation) bool {
	if !obs.HasNegotiatedResult() {
		return false
	}
	// Already negotiated PQC or legacy -> no downgrade confirmation needed.
	if (obs.TLSVersion > 0 && obs.TLSVersion <= model.TLSVersion12) || model.IsLegacySSHKEX(obs.SelectedKEX) {
		return false
	}
	if model.IsPQCTLSCurve(obs.SelectedGroupID) || model.IsPQCTLSGroupName(obs.SelectedGroup) || model.IsPQCSSHKEX(obs.SelectedKEX) {
		return false
	}
	// TLS/QUIC or SSH: client offered PQC, classical negotiated.
	if obs.ClientOfferedPQC {
		return true
	}
	// SSH: observed server KEXINIT did not advertise PQC KEX.
	if len(obs.SSHServerKEX) > 0 {
		for _, alg := range obs.SSHServerKEX {
			if model.IsPQCSSHKEX(alg) {
				return false
			}
		}
		return true
	}
	return false
}

// ProbeDestination validates and runs a manual probe associated with a session destination.
// On a classified result it persists the user-provided name for future probes and applies both
// name and probe to the destination connections where the user source wins by precedence.
func (c *coordinator) ProbeDestination(ctx context.Context, ip string, port uint16, transport, hostname string) (model.ProbeResult, bool, string, error) {
	if c.sched == nil {
		return model.ProbeResult{}, false, "", fmt.Errorf("scheduler no configurado")
	}
	if c.st == nil {
		return model.ProbeResult{}, false, "", fmt.Errorf("almacén de sesión no configurado")
	}
	targetIP := normalizeDestIP(ip)
	if targetIP == "" || port == 0 {
		return model.ProbeResult{}, false, "", fmt.Errorf("destino inválido: indica IP y puerto")
	}
	tr := normalizeCoordTransport(transport)
	host, err := normalizeUserHostname(hostname)
	if err != nil {
		return model.ProbeResult{}, false, "", err
	}
	if !c.destinationExists(targetIP, port, tr) {
		return model.ProbeResult{}, false, "", fmt.Errorf("el destino %s no está en la sesión", net.JoinHostPort(targetIP, strconv.Itoa(int(port))))
	}

	res := c.sched.ProbeDestination(ctx, targetIP, port, host, tr)
	state, _ := model.ClassifyServer(res)
	if state != model.ServerStatePQC && state != model.ServerStateClasico && state != model.ServerStateLegacy {
		reason := "el sondeo no clasificó el servidor"
		if strings.TrimSpace(res.Error) != "" {
			reason = "el sondeo falló: " + res.Error
		} else if res.SNIRequired {
			reason = "el servidor rechazó el sondeo sin nombre"
		} else if strings.TrimSpace(res.Reason) != "" {
			reason = res.Reason
		}
		return res, false, reason, nil
	}

	confidence := model.NameConfidenceAproximada
	if res.Certificate != nil && res.Certificate.Valid {
		confidence = model.NameConfidenceAlta
	}
	dk := destKey{ip: targetIP, port: port, transport: tr}
	prev, hadPrev := c.getUserName(dk)
	c.setUserName(dk, userNameEntry{name: host, confidence: confidence})
	if !c.st.ApplyProbeToDestination(targetIP, port, tr, host, res) {
		if hadPrev {
			c.setUserName(dk, prev)
		} else {
			c.deleteUserName(dk)
		}
		return res, false, "otra conexión al mismo destino tiene un nombre de mayor precedencia", nil
	}
	return res, true, "resultado aplicado a " + net.JoinHostPort(targetIP, strconv.Itoa(int(port))), nil
}

func (c *coordinator) destinationExists(ip string, port uint16, transport string) bool {
	snap := c.st.Snapshot()
	for _, sc := range snap.Connections {
		if normalizeDestIP(sc.RemoteIP) == ip && sc.RemotePort == port && normalizeCoordTransport(sc.Transport) == transport {
			return true
		}
	}
	return false
}

func normalizeDestIP(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	if addr, err := netip.ParseAddr(s); err == nil {
		return addr.Unmap().String()
	}
	return s
}

func normalizeUserHostname(raw string) (string, error) {
	h := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(raw), "."))
	if h == "" {
		return "", fmt.Errorf("indica el nombre del servicio")
	}
	if _, err := netip.ParseAddr(h); err == nil {
		return "", fmt.Errorf("indica el nombre del servicio, no una dirección IP")
	}
	if strings.HasPrefix(h, "*.") || !names.IsValidDNSName(h) {
		return "", fmt.Errorf("el nombre %q no es un nombre DNS válido", raw)
	}
	return h, nil
}

func (c *coordinator) getUserName(dk destKey) (userNameEntry, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	e, ok := c.userNames[dk]
	return e, ok
}

func (c *coordinator) setUserName(dk destKey, e userNameEntry) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.userNames == nil {
		c.userNames = make(map[destKey]userNameEntry)
	}
	c.userNames[dk] = e
}

func (c *coordinator) deleteUserName(dk destKey) {
	c.mu.Lock()
	defer c.mu.Unlock()
	delete(c.userNames, dk)
}

func (c *coordinator) userNameSnapshot() map[destKey]userNameEntry {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make(map[destKey]userNameEntry, len(c.userNames))
	for k, v := range c.userNames {
		out[k] = v
	}
	return out
}

// pollAndEnrichOnce executes one poll and enriches all connections concurrently.
// It waits until all enrichment finishes or ctx expires.
func (c *coordinator) pollAndEnrichOnce(ctx context.Context) error {
	conns, err := c.pollAndStore(ctx)
	if err != nil {
		return err
	}
	c.enrich(ctx, conns)
	return nil
}

// pollAndStore lists live sockets and applies them to the store, serialized by pollMu.
func (c *coordinator) pollAndStore(ctx context.Context) ([]model.Connection, error) {
	c.pollMu.Lock()
	defer c.pollMu.Unlock()
	conns, err := c.poller.PollOnce(ctx)
	if err != nil {
		return nil, err
	}
	c.st.UpsertConnections(conns)
	c.flushPendingObservations(ctx)
	return conns, nil
}

// enrich resolves names, probes destinations, and detects client capabilities for conns.
// It waits until all enrichment finishes or ctx expires.
func (c *coordinator) enrich(ctx context.Context, conns []model.Connection) {
	c.resolver.RefreshDNSCache()

	// Collect any already-known observed SNIs from the store so probes use them.
	snapNow := c.st.Snapshot()
	userNames := c.userNameSnapshot()
	observedSNIByDest := make(map[destKey]string)
	observedDNSByDest := make(map[destKey]string)
	for _, sc := range snapNow.Connections {
		dk := destKey{ip: normalizeDestIP(sc.RemoteIP), port: sc.RemotePort, transport: normalizeCoordTransport(sc.Transport)}
		switch sc.NameSource {
		case model.NameSourceSNIObservado:
			if sc.Hostname != "" && !sc.ECHFront {
				if _, ok := observedSNIByDest[dk]; !ok {
					observedSNIByDest[dk] = sc.Hostname
				}
			}
		case model.NameSourceDNSObservado:
			if sc.Hostname != "" {
				if _, ok := observedDNSByDest[dk]; !ok {
					observedDNSByDest[dk] = sc.Hostname
				}
			}
		}
	}

	// 1. Resolve unique IPs concurrently (capped at 16) before probing so SNI is populated when available.
	uniqueIPs := make(map[string]struct{})
	for _, conn := range conns {
		uniqueIPs[conn.RemoteIP] = struct{}{}
	}
	resolvedByIP := make(map[string]string, len(uniqueIPs))
	resolvedSourceByIP := make(map[string]model.NameSource, len(uniqueIPs))
	var resMu sync.Mutex
	var nameWG sync.WaitGroup
	nameSem := make(chan struct{}, 16)
	for ip := range uniqueIPs {
		nameWG.Add(1)
		go func(targetIP string) {
			defer nameWG.Done()
			select {
			case nameSem <- struct{}{}:
				defer func() { <-nameSem }()
			case <-ctx.Done():
				return
			}
			rn := c.resolver.Resolve(ctx, targetIP)
			if rn.Hostname != "" {
				c.st.SetHostname(targetIP, rn)
				resMu.Lock()
				resolvedByIP[targetIP] = rn.Hostname
				resolvedSourceByIP[targetIP] = rn.Source
				resMu.Unlock()
			}
		}(ip)
	}
	nameWG.Wait()

	// 2. Probe unique (ip, port, transport) destinations and detect client capabilities concurrently.
	uniqueDests := make(map[destKey]string)
	for _, conn := range conns {
		tr := normalizeCoordTransport(conn.Transport)
		ip := normalizeDestIP(conn.RemoteIP)
		dk := destKey{ip: ip, port: conn.RemotePort, transport: tr}
		if _, exists := uniqueDests[dk]; exists {
			continue
		}
		entry, hasUser := userNames[dk]
		if hasUser && entry.name != "" {
			c.st.SetDestinationHostname(ip, conn.RemotePort, tr, entry.name, model.NameSourceUsuario, entry.confidence)
		}
		host := observedSNIByDest[dk]
		if host == "" {
			host = observedDNSByDest[dk]
		}
		if host == "" && resolvedSourceByIP[conn.RemoteIP] == model.NameSourceDNSObservado {
			host = resolvedByIP[conn.RemoteIP]
		}
		if host == "" && hasUser {
			host = entry.name
		}
		if host == "" {
			host = resolvedByIP[conn.RemoteIP]
		}
		uniqueDests[dk] = host
	}

	uniqueApps := make(map[appProtoKey]struct{})
	for _, conn := range conns {
		proto := protocolForPortAndTransport(conn.RemotePort, conn.Transport)
		uniqueApps[appProtoKey{exe: conn.Executable, app: conn.AppName, proto: proto}] = struct{}{}
	}

	var wg sync.WaitGroup

	// Client capability detection.
	for ak := range uniqueApps {
		wg.Add(1)
		go func(k appProtoKey) {
			defer wg.Done()
			cap := c.detector.Detect(ctx, k.proto, k.app, k.exe)
			c.st.SetClientCapability(k.exe, k.app, k.proto, cap)
		}(ak)
	}

	// Destination probing.
	for dk, hostname := range uniqueDests {
		wg.Add(1)
		go func(target destKey, host string) {
			defer wg.Done()
			if !c.markInFlight(target) {
				return
			}
			defer c.clearInFlight(target)

			res := c.sched.ProbeWithTransport(ctx, target.ip, target.port, host, target.transport)
			if entry, ok := c.getUserName(target); ok && !strings.EqualFold(entry.name, host) {
				return
			}
			c.st.SetProbeResult(target.ip, target.port, res)
		}(dk, hostname)
	}

	done := make(chan struct{})
	go func() {
		wg.Wait()
		close(done)
	}()

	select {
	case <-done:
	case <-ctx.Done():
	}
}

// runBackground polls continuously at the configured interval, enriching destinations asynchronously.
func (c *coordinator) runBackground(ctx context.Context) {
	pollTick := func() {
		// Skip this tick if the previous socket listing has not finished yet.
		if !c.bgPolling.CompareAndSwap(false, true) {
			return
		}
		go func() {
			defer c.bgPolling.Store(false)
			enrichCtx, cancel := context.WithTimeout(ctx, probe.DefaultTimeout+2*time.Second)
			conns, err := c.pollAndStore(enrichCtx)
			if err != nil || !c.bgEnriching.CompareAndSwap(false, true) {
				// Listing failed, or the previous enrichment is still running: the next
				// tick will enrich the then-current listing.
				cancel()
				return
			}
			go func() {
				defer cancel()
				defer c.bgEnriching.Store(false)
				c.enrich(enrichCtx, conns)
			}()
		}()
	}

	pollTick()
	ticker := time.NewTicker(c.poller.Interval())
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			c.stopCaptureLoop()
			return
		case <-ticker.C:
			pollTick()
		}
	}
}

func (c *coordinator) markInFlight(dk destKey) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if _, exists := c.inFlightDst[dk]; exists {
		return false
	}
	c.inFlightDst[dk] = struct{}{}
	return true
}

func (c *coordinator) clearInFlight(dk destKey) {
	c.mu.Lock()
	defer c.mu.Unlock()
	delete(c.inFlightDst, dk)
}

func normalizeCoordTransport(t string) string {
	if strings.EqualFold(strings.TrimSpace(t), model.TransportQUIC) {
		return model.TransportQUIC
	}
	return model.TransportTCP
}

func protocolForPort(port uint16) string {
	return protocolForPortAndTransport(port, model.TransportTCP)
}

func protocolForPortAndTransport(port uint16, transport string) string {
	if normalizeCoordTransport(transport) == model.TransportQUIC {
		return "tls"
	}
	for _, p := range probe.DefaultSSHPorts {
		if port == p {
			return "ssh"
		}
	}
	return "tls"
}
