package probe

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"

	"pqc-monitor/internal/model"
)

const (
	// DefaultMaxConcurrency caps simultaneous outbound probes.
	DefaultMaxConcurrency = 8
	// DefaultSuccessTTL is the cache duration for successful probe results.
	DefaultSuccessTTL = 30 * time.Minute
	// DefaultErrorTTL is the cache duration for failed probe results.
	DefaultErrorTTL = 5 * time.Minute
)

var (
	// DefaultTLSPorts are probed as TLS per server-probing spec.
	DefaultTLSPorts = []uint16{443, 8443, 993, 995, 465, 636, 853, 5223}
	// DefaultSSHPorts are probed as SSH per server-probing spec.
	DefaultSSHPorts = []uint16{22}
	// DefaultQUICPorts are probed as QUIC when transport is "quic".
	DefaultQUICPorts = []uint16{443}
	// DefaultPlaintextPorts are classified as plaintext without probing.
	DefaultPlaintextPorts = []uint16{80, 21, 23, 110, 143}

	privatePrefixes = []netip.Prefix{
		netip.MustParsePrefix("10.0.0.0/8"),
		netip.MustParsePrefix("172.16.0.0/12"),
		netip.MustParsePrefix("192.168.0.0/16"),
		netip.MustParsePrefix("fc00::/7"),
	}
)

// Exclusions holds validated host/CIDR exclusion rules.
type Exclusions struct {
	prefixes []netip.Prefix
	hosts    []string
}

// ParseExclusions parses a comma-separated list of hostnames, IPs, or CIDRs.
// Returns an error identifying the invalid token if any CIDR is malformed.
func ParseExclusions(raw string) (*Exclusions, error) {
	ex := &Exclusions{}
	if strings.TrimSpace(raw) == "" {
		return ex, nil
	}
	for _, part := range strings.Split(raw, ",") {
		item := strings.TrimSpace(part)
		if item == "" {
			continue
		}
		if strings.Contains(item, "/") {
			pfx, err := netip.ParsePrefix(item)
			if err != nil {
				return nil, fmt.Errorf("valor CIDR inválido %q: %w", item, err)
			}
			ex.prefixes = append(ex.prefixes, pfx)
			continue
		}
		if addr, err := netip.ParseAddr(item); err == nil {
			unmapped := addr.Unmap()
			ex.prefixes = append(ex.prefixes, netip.PrefixFrom(unmapped, unmapped.BitLen()))
			continue
		}
		ex.hosts = append(ex.hosts, strings.ToLower(strings.TrimSuffix(item, ".")))
	}
	return ex, nil
}

// Match reports whether ip or hostname matches any exclusion rule.
func (e *Exclusions) Match(ip, hostname string) bool {
	if e == nil {
		return false
	}
	if addr, err := netip.ParseAddr(strings.TrimSpace(ip)); err == nil {
		unmapped := addr.Unmap()
		for _, pfx := range e.prefixes {
			if pfx.Contains(unmapped) {
				return true
			}
		}
	}
	h := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(hostname), "."))
	if h != "" {
		for _, rule := range e.hosts {
			if h == rule || strings.HasSuffix(h, "."+rule) {
				return true
			}
		}
	}
	return false
}

// IsPrivateIP reports whether rawIP belongs to RFC 1918 IPv4 or IPv6 ULA ranges.
func IsPrivateIP(rawIP string) bool {
	addr, err := netip.ParseAddr(strings.TrimSpace(rawIP))
	if err != nil {
		return false
	}
	unmapped := addr.Unmap()
	for _, pfx := range privatePrefixes {
		if pfx.Contains(unmapped) {
			return true
		}
	}
	return false
}

// TLSProbeFunc executes a single TLS probe.
type TLSProbeFunc func(ctx context.Context, host string, port uint16, sni string) model.ProbeResult

// SSHProbeFunc executes a single SSH probe.
type SSHProbeFunc func(ctx context.Context, host string, port uint16) model.ProbeResult

// QUICProbeFunc executes a single QUIC Initial probe.
type QUICProbeFunc func(ctx context.Context, host string, port uint16, sni string) model.ProbeResult

// SchedulerConfig configures port classification, limits, cache TTLs, and exclusions.
type SchedulerConfig struct {
	TLSPorts       []uint16
	SSHPorts       []uint16
	QUICPorts      []uint16
	PlaintextPorts []uint16
	MaxConcurrency int
	Timeout        time.Duration
	SuccessTTL     time.Duration
	ErrorTTL       time.Duration
	NoPrivate      bool
	NoSSH          bool
	Exclusions     *Exclusions
	TLSProbe       TLSProbeFunc
	SSHProbe       SSHProbeFunc
	QUICProbe      QUICProbeFunc
	Clock          func() time.Time
}

type cacheEntry struct {
	result    model.ProbeResult
	expiresAt time.Time
}

// Scheduler coordinates bounded, cached, exclusion-aware TLS/SSH/QUIC probing.
type Scheduler struct {
	tlsPorts       map[uint16]struct{}
	sshPorts       map[uint16]struct{}
	quicPorts      map[uint16]struct{}
	plaintextPorts map[uint16]struct{}
	timeout        time.Duration
	successTTL     time.Duration
	errorTTL       time.Duration
	noPrivate      bool
	noSSH          bool
	exclusions     *Exclusions

	probeTLS  TLSProbeFunc
	probeSSH  SSHProbeFunc
	probeQUIC QUICProbeFunc
	now       func() time.Time

	sem chan struct{}

	mu    sync.RWMutex
	cache map[string]cacheEntry
}

// NewScheduler constructs a Scheduler with sensible defaults from the specification.
func NewScheduler(cfg SchedulerConfig) *Scheduler {
	tlsList := cfg.TLSPorts
	if len(tlsList) == 0 {
		tlsList = DefaultTLSPorts
	}
	sshList := cfg.SSHPorts
	if len(sshList) == 0 {
		sshList = DefaultSSHPorts
	}
	quicList := cfg.QUICPorts
	if len(quicList) == 0 {
		quicList = DefaultQUICPorts
	}
	plainList := cfg.PlaintextPorts
	if len(plainList) == 0 {
		plainList = DefaultPlaintextPorts
	}
	maxConc := cfg.MaxConcurrency
	if maxConc <= 0 {
		maxConc = DefaultMaxConcurrency
	}
	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = DefaultTimeout
	}
	successTTL := cfg.SuccessTTL
	if successTTL <= 0 {
		successTTL = DefaultSuccessTTL
	}
	errorTTL := cfg.ErrorTTL
	if errorTTL <= 0 {
		errorTTL = DefaultErrorTTL
	}
	clock := cfg.Clock
	if clock == nil {
		clock = time.Now
	}

	s := &Scheduler{
		tlsPorts:       portSet(tlsList),
		sshPorts:       portSet(sshList),
		quicPorts:      portSet(quicList),
		plaintextPorts: portSet(plainList),
		timeout:        timeout,
		successTTL:     successTTL,
		errorTTL:       errorTTL,
		noPrivate:      cfg.NoPrivate,
		noSSH:          cfg.NoSSH,
		exclusions:     cfg.Exclusions,
		now:            clock,
		sem:            make(chan struct{}, maxConc),
		cache:          make(map[string]cacheEntry),
	}

	if cfg.TLSProbe != nil {
		s.probeTLS = cfg.TLSProbe
	} else {
		s.probeTLS = func(ctx context.Context, host string, port uint16, sni string) model.ProbeResult {
			return ProbeTLS(ctx, host, port, sni, WithTLSTimeout(s.timeout))
		}
	}
	if cfg.SSHProbe != nil {
		s.probeSSH = cfg.SSHProbe
	} else {
		s.probeSSH = func(ctx context.Context, host string, port uint16) model.ProbeResult {
			return ProbeSSH(ctx, host, port, WithSSHTimeout(s.timeout))
		}
	}
	if cfg.QUICProbe != nil {
		s.probeQUIC = cfg.QUICProbe
	} else {
		s.probeQUIC = func(ctx context.Context, host string, port uint16, sni string) model.ProbeResult {
			return ProbeQUIC(ctx, host, port, sni, WithQUICTimeout(s.timeout))
		}
	}

	return s
}

// Probe evaluates a discovered TCP destination.
func (s *Scheduler) Probe(ctx context.Context, ip string, port uint16, hostname string) model.ProbeResult {
	return s.ProbeWithTransport(ctx, ip, port, hostname, model.TransportTCP)
}

// ProbeWithTransport evaluates a discovered destination for the given transport ("tcp" or "quic"),
// respecting exclusions, plaintext/unlisted ports, cache TTL, concurrency limit, and timeout.
func (s *Scheduler) ProbeWithTransport(ctx context.Context, ip string, port uint16, hostname, transport string) model.ProbeResult {
	return s.probeInternal(ctx, ip, port, hostname, transport, false, false)
}

// ProbeDestination probes a destination with an explicit name (SNI), connecting to ip:port,
// ignoring a cached result while still storing the new one. It respects exclusions,
// concurrency limits and timeout, and is used when the user applies a manual probe to a
// session destination.
func (s *Scheduler) ProbeDestination(ctx context.Context, ip string, port uint16, sni, transport string) model.ProbeResult {
	return s.probeInternal(ctx, ip, port, sni, transport, false, true)
}

// ProbeFresh probes the exact IP with the observed SNI and transport, bypassing the cache
// if the cached entry used a different SNI (used for downgrade confirmation per design D7).
func (s *Scheduler) ProbeFresh(ctx context.Context, ip string, port uint16, sni, transport string) model.ProbeResult {
	return s.probeInternal(ctx, ip, port, sni, transport, true, false)
}

func (s *Scheduler) probeInternal(ctx context.Context, ip string, port uint16, hostname, transport string, requireMatchingSNI, skipCacheRead bool) model.ProbeResult {
	tr := normalizeProbeTransport(transport)
	displayHost := ip
	if hostname != "" {
		displayHost = hostname
	}

	if s.exclusions.Match(ip, hostname) {
		return model.ProbeResult{
			Host:        displayHost,
			Port:        port,
			Transport:   tr,
			ServerState: model.ServerStateExcluido,
			Reason:      "excluido por configuración",
			ProbedAt:    s.now().UTC(),
		}
	}
	if s.noPrivate && IsPrivateIP(ip) {
		return model.ProbeResult{
			Host:        displayHost,
			Port:        port,
			Transport:   tr,
			ServerState: model.ServerStateExcluido,
			Reason:      "red privada excluida",
			ProbedAt:    s.now().UTC(),
		}
	}

	var isTLS, isSSH, isQUIC bool
	if tr == model.TransportQUIC {
		_, isQUIC = s.quicPorts[port]
		if !isQUIC {
			return model.ProbeResult{
				Host:        displayHost,
				Port:        port,
				Transport:   tr,
				ServerState: model.ServerStateNoAuditado,
				Reason:      fmt.Sprintf("puerto %d no auditado", port),
				ProbedAt:    s.now().UTC(),
			}
		}
	} else {
		if _, isPlain := s.plaintextPorts[port]; isPlain {
			return model.ProbeResult{
				Host:        displayHost,
				Port:        port,
				Transport:   tr,
				Protocol:    "plaintext",
				ServerState: model.ServerStateTextoClaro,
				Reason:      "puerto en texto claro",
				ProbedAt:    s.now().UTC(),
			}
		}

		_, isTLS = s.tlsPorts[port]
		_, isSSH = s.sshPorts[port]

		if isSSH && s.noSSH {
			return model.ProbeResult{
				Host:        displayHost,
				Port:        port,
				Transport:   tr,
				Protocol:    "ssh",
				ServerState: model.ServerStateExcluido,
				Reason:      "sondeo SSH desactivado",
				ProbedAt:    s.now().UTC(),
			}
		}
		if !isTLS && !isSSH {
			return model.ProbeResult{
				Host:        displayHost,
				Port:        port,
				Transport:   tr,
				ServerState: model.ServerStateNoAuditado,
				Reason:      fmt.Sprintf("puerto %d no auditado", port),
				ProbedAt:    s.now().UTC(),
			}
		}
	}

	key := cacheKey(displayHost, port, tr)
	wantSNI := sanitizeSNI(hostname)
	if !skipCacheRead {
		if cached, ok := s.getCached(key); ok {
			if !requireMatchingSNI || isSSH || strings.EqualFold(cached.SNI, wantSNI) {
				return cached
			}
		}
	}

	// Acquire bounded concurrency slot.
	select {
	case s.sem <- struct{}{}:
		defer func() { <-s.sem }()
	case <-ctx.Done():
		res := model.ProbeResult{
			Host:      displayHost,
			Port:      port,
			Transport: tr,
			Error:     formatProbeError(ctx.Err()),
			ProbedAt:  s.now().UTC(),
		}
		res.ServerState, res.Reason = model.ClassifyServer(res)
		return res
	}

	// Re-check cache after waiting on semaphore.
	if !skipCacheRead {
		if cached, ok := s.getCached(key); ok {
			if !requireMatchingSNI || isSSH || strings.EqualFold(cached.SNI, wantSNI) {
				return cached
			}
		}
	}

	probeCtx, cancel := context.WithTimeout(ctx, s.timeout)
	defer cancel()

	var res model.ProbeResult
	switch {
	case isQUIC:
		res = s.probeQUIC(probeCtx, ip, port, hostname)
	case isSSH:
		res = s.probeSSH(probeCtx, ip, port)
	default:
		res = s.probeTLS(probeCtx, ip, port, hostname)
	}
	if res.Transport == "" {
		res.Transport = tr
	}
	res.ProbedAt = s.now().UTC()

	ttl := s.successTTL
	if res.Error != "" || res.SNIRequired {
		ttl = s.errorTTL
	}
	s.putCache(key, res, ttl)
	return res
}

// ProbeManual probes an arbitrary host[:port] over TCP on demand, ignoring cache and exclusions.
func (s *Scheduler) ProbeManual(ctx context.Context, host string, port uint16) model.ProbeResult {
	return s.ProbeManualWithTransport(ctx, host, port, model.TransportTCP)
}

// ProbeManualWithTransport probes an arbitrary host[:port] on demand, ignoring cache and exclusions.
// If transport is "quic", runs a QUIC probe (default port 443); otherwise selects SSH or TLS by port.
func (s *Scheduler) ProbeManualWithTransport(ctx context.Context, host string, port uint16, transport string) model.ProbeResult {
	if port == 0 {
		port = 443
	}
	probeCtx, cancel := context.WithTimeout(ctx, s.timeout)
	defer cancel()

	tr := normalizeProbeTransport(transport)
	if tr == model.TransportQUIC {
		res := s.probeQUIC(probeCtx, host, port, host)
		if res.Transport == "" {
			res.Transport = model.TransportQUIC
		}
		res.ProbedAt = s.now().UTC()
		return res
	}

	if _, isSSH := s.sshPorts[port]; isSSH {
		res := s.probeSSH(probeCtx, host, port)
		if res.Transport == "" {
			res.Transport = model.TransportTCP
		}
		res.ProbedAt = s.now().UTC()
		return res
	}
	res := s.probeTLS(probeCtx, host, port, host)
	if res.Transport == "" {
		res.Transport = model.TransportTCP
	}
	res.ProbedAt = s.now().UTC()
	return res
}

// ParseHostPort parses "HOST" or "HOST:PORT" (including IPv6 "[::1]:443"), defaulting to port 443.
func ParseHostPort(raw string) (host string, port uint16, err error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", 0, fmt.Errorf("debe indicar un host")
	}

	// Handle bracketed IPv6 or host:port.
	if h, pStr, splitErr := net.SplitHostPort(s); splitErr == nil {
		if strings.TrimSpace(h) == "" {
			return "", 0, fmt.Errorf("host vacío en %q", raw)
		}
		p, convErr := strconv.Atoi(pStr)
		if convErr != nil || p < 1 || p > 65535 {
			return "", 0, fmt.Errorf("puerto inválido %q en %q", pStr, raw)
		}
		return h, uint16(p), nil
	}

	// Bare IPv6 address without brackets or port (e.g., "2606:4700:4700::1111").
	if addr, parseErr := netip.ParseAddr(s); parseErr == nil {
		return addr.String(), 443, nil
	}
	// Bare bracketed IPv6 without port (e.g., "[::1]").
	if strings.HasPrefix(s, "[") && strings.HasSuffix(s, "]") {
		inner := s[1 : len(s)-1]
		if addr, parseErr := netip.ParseAddr(inner); parseErr == nil {
			return addr.String(), 443, nil
		}
	}

	return s, 443, nil
}

func (s *Scheduler) getCached(key string) (model.ProbeResult, bool) {
	s.mu.RLock()
	entry, ok := s.cache[key]
	s.mu.RUnlock()
	if !ok || !s.now().Before(entry.expiresAt) {
		return model.ProbeResult{}, false
	}
	return entry.result, true
}

func (s *Scheduler) putCache(key string, res model.ProbeResult, ttl time.Duration) {
	s.mu.Lock()
	s.cache[key] = cacheEntry{
		result:    res,
		expiresAt: s.now().Add(ttl),
	}
	s.mu.Unlock()
}

func normalizeProbeTransport(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "quic", "udp":
		return model.TransportQUIC
	default:
		return model.TransportTCP
	}
}

func cacheKey(host string, port uint16, transport string) string {
	return net.JoinHostPort(strings.ToLower(strings.TrimSpace(host)), strconv.Itoa(int(port))) + "/" + normalizeProbeTransport(transport)
}

func portSet(ports []uint16) map[uint16]struct{} {
	m := make(map[uint16]struct{}, len(ports))
	for _, p := range ports {
		m[p] = struct{}{}
	}
	return m
}
