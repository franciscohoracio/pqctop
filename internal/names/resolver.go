package names

import (
	"context"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"

	"pqc-monitor/internal/model"
)

const (
	defaultLookupTimeout = 2 * time.Second
	defaultPTRCacheTTL   = 10 * time.Minute

	// ObservedNameRetention is how long an IP -> name association learned from a captured DNS
	// answer is kept after the last answer that confirmed it.
	ObservedNameRetention = 30 * time.Minute
	// MaxObservedNames caps the IPs held from captured DNS answers; the least recently
	// confirmed one is evicted first.
	MaxObservedNames = 4096
)

// ResolvedName holds a resolved hostname along with its source and confidence level.
type ResolvedName struct {
	Hostname   string
	Source     model.NameSource
	Confidence model.NameConfidence
}

// LookupBackend abstracts reverse and forward DNS lookups for testability.
type LookupBackend interface {
	LookupAddr(ctx context.Context, addr string) ([]string, error)
	LookupIPAddr(ctx context.Context, host string) ([]net.IPAddr, error)
}

// DNSCacheReader returns a snapshot mapping normalized IP strings to hostnames.
type DNSCacheReader func() map[string]string

type observedEntry struct {
	name     string
	lastSeen time.Time
}

type ptrCacheEntry struct {
	result    ResolvedName
	expiresAt time.Time
}

// Resolver maps destination IP addresses to hostnames using the OS DNS cache (Windows)
// and forward-validated PTR lookups, tracking source and confidence.
type Resolver struct {
	backend       LookupBackend
	dnsCacheRead  DNSCacheReader
	lookupTimeout time.Duration
	cacheTTL      time.Duration
	now           func() time.Time

	mu        sync.RWMutex
	dnsCache  map[string]string
	ptrCache  map[string]ptrCacheEntry
	observed  map[string]observedEntry // from captured DNS answers; memory only
	lastPrune time.Time
}

// Option configures a Resolver.
type Option func(*Resolver)

// WithLookupBackend overrides the DNS lookup backend (default: net.DefaultResolver).
func WithLookupBackend(b LookupBackend) Option {
	return func(r *Resolver) {
		if b != nil {
			r.backend = b
		}
	}
}

// WithDNSCacheReader overrides the system DNS cache reader.
func WithDNSCacheReader(fn DNSCacheReader) Option {
	return func(r *Resolver) {
		if fn != nil {
			r.dnsCacheRead = fn
		}
	}
}

// WithLookupTimeout sets the per-lookup timeout when the caller context has no shorter deadline.
func WithLookupTimeout(d time.Duration) Option {
	return func(r *Resolver) {
		if d > 0 {
			r.lookupTimeout = d
		}
	}
}

// WithClock overrides the clock used for cache expiration.
func WithClock(fn func() time.Time) Option {
	return func(r *Resolver) {
		if fn != nil {
			r.now = fn
		}
	}
}

// NewResolver constructs a Resolver with platform DNS cache support and net.DefaultResolver.
func NewResolver(opts ...Option) *Resolver {
	r := &Resolver{
		backend:       net.DefaultResolver,
		dnsCacheRead:  readSystemDNSCache,
		lookupTimeout: defaultLookupTimeout,
		cacheTTL:      defaultPTRCacheTTL,
		now:           time.Now,
		dnsCache:      make(map[string]string),
		ptrCache:      make(map[string]ptrCacheEntry),
		observed:      make(map[string]observedEntry),
	}
	for _, opt := range opts {
		opt(r)
	}
	return r
}

// RefreshDNSCache reloads the IP -> hostname map from the OS DNS cache (Windows only; empty elsewhere).
func (r *Resolver) RefreshDNSCache() {
	raw := r.dnsCacheRead()
	normalized := make(map[string]string, len(raw))
	for rawIP, host := range raw {
		ip, ok := normalizeIP(rawIP)
		if !ok {
			continue
		}
		clean := cleanHostname(host)
		if clean == "" || IsReservedName(clean) {
			continue
		}
		if _, exists := normalized[ip]; !exists {
			normalized[ip] = clean
		}
	}

	r.mu.Lock()
	r.dnsCache = normalized
	r.mu.Unlock()
}

// AddObserved records that name resolved to addrs in a DNS answer captured at time at. The name
// must be a syntactically valid, non-reserved DNS name. An IP already known is re-associated
// with the newest name (connections opened afterwards use the latest resolution). Entries are
// held in memory only, for ObservedNameRetention after their last confirmation and up to
// MaxObservedNames IPs.
func (r *Resolver) AddObserved(name string, addrs []netip.Addr, at time.Time) {
	host := cleanHostname(name)
	if !IsValidDNSName(host) || strings.HasPrefix(host, "*.") || IsReservedName(host) || len(addrs) == 0 {
		return
	}
	if at.IsZero() {
		at = r.now()
	}

	r.mu.Lock()
	defer r.mu.Unlock()
	r.pruneObservedLocked()
	for _, a := range addrs {
		if !a.IsValid() {
			continue
		}
		ip := a.Unmap().String()
		if _, exists := r.observed[ip]; !exists && len(r.observed) >= MaxObservedNames {
			r.evictOldestObservedLocked()
		}
		r.observed[ip] = observedEntry{name: host, lastSeen: at}
	}
}

// evictOldestObservedLocked drops the least recently confirmed observed entry. It is a linear
// scan, run only when the table is full (bounded by MaxObservedNames).
func (r *Resolver) evictOldestObservedLocked() {
	var (
		oldestIP string
		oldestAt time.Time
	)
	for ip, e := range r.observed {
		if oldestIP == "" || e.lastSeen.Before(oldestAt) {
			oldestIP, oldestAt = ip, e.lastSeen
		}
	}
	if oldestIP != "" {
		delete(r.observed, oldestIP)
	}
}

// pruneObservedLocked drops expired observed entries, at most once a minute, so names are not
// held in memory past ObservedNameRetention.
func (r *Resolver) pruneObservedLocked() {
	now := r.now()
	if now.Sub(r.lastPrune) < time.Minute {
		return
	}
	r.lastPrune = now
	for ip, e := range r.observed {
		if now.Sub(e.lastSeen) > ObservedNameRetention {
			delete(r.observed, ip)
		}
	}
}

// ClearObserved forgets every name learned from captured DNS answers (called when capture stops).
func (r *Resolver) ClearObserved() {
	r.mu.Lock()
	r.observed = make(map[string]observedEntry)
	r.mu.Unlock()
}

// ObservedName returns the unexpired name learned from captured DNS answers for ip, if any.
func (r *Resolver) ObservedName(rawIP string) (ResolvedName, bool) {
	ip, ok := normalizeIP(rawIP)
	if !ok {
		return ResolvedName{}, false
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.observedLocked(ip)
}

func (r *Resolver) observedLocked(ip string) (ResolvedName, bool) {
	e, found := r.observed[ip]
	if !found || r.now().Sub(e.lastSeen) > ObservedNameRetention {
		return ResolvedName{}, false
	}
	return ResolvedName{
		Hostname:   e.name,
		Source:     model.NameSourceDNSObservado,
		Confidence: model.NameConfidenceAlta,
	}, true
}

// Resolve looks up a hostname for ip, checking names observed in captured DNS answers first
// (alta), then the OS DNS cache (alta, Windows) and then forward-validated PTR resolution
// (aproximada). Returns an empty ResolvedName if none validates.
func (r *Resolver) Resolve(ctx context.Context, rawIP string) ResolvedName {
	ip, ok := normalizeIP(rawIP)
	if !ok {
		return ResolvedName{}
	}

	// 0. Captured DNS answers: high confidence.
	r.mu.RLock()
	if rn, found := r.observedLocked(ip); found {
		r.mu.RUnlock()
		return rn
	}
	// 1. OS DNS cache (Windows): high confidence.
	if host, found := r.dnsCache[ip]; found {
		r.mu.RUnlock()
		return ResolvedName{
			Hostname:   host,
			Source:     model.NameSourceDNSCache,
			Confidence: model.NameConfidenceAlta,
		}
	}
	// 2. Cached PTR result.
	if entry, found := r.ptrCache[ip]; found && r.now().Before(entry.expiresAt) {
		r.mu.RUnlock()
		return entry.result
	}
	r.mu.RUnlock()

	// 3. Forward-validated PTR lookup.
	result := r.resolveValidatedPTR(ctx, ip)

	r.mu.Lock()
	r.ptrCache[ip] = ptrCacheEntry{
		result:    result,
		expiresAt: r.now().Add(r.cacheTTL),
	}
	r.mu.Unlock()

	return result
}

func (r *Resolver) resolveValidatedPTR(ctx context.Context, ip string) ResolvedName {
	lookupCtx, cancel := context.WithTimeout(ctx, r.lookupTimeout)
	defer cancel()

	candidates, err := r.backend.LookupAddr(lookupCtx, ip)
	if err != nil || len(candidates) == 0 {
		return ResolvedName{}
	}

	for _, rawCandidate := range candidates {
		candidate := cleanHostname(rawCandidate)
		if candidate == "" || IsReservedName(candidate) {
			continue
		}
		if r.validatesForward(lookupCtx, candidate, ip) {
			return ResolvedName{
				Hostname:   candidate,
				Source:     model.NameSourcePTR,
				Confidence: model.NameConfidenceAproximada,
			}
		}
	}

	return ResolvedName{}
}

func (r *Resolver) validatesForward(ctx context.Context, host, wantIP string) bool {
	addrs, err := r.backend.LookupIPAddr(ctx, host)
	if err != nil {
		return false
	}
	for _, a := range addrs {
		addr, ok := netip.AddrFromSlice(a.IP)
		if !ok {
			continue
		}
		if addr.Unmap().String() == wantIP {
			return true
		}
	}
	return false
}

func normalizeIP(raw string) (string, bool) {
	addr, err := netip.ParseAddr(strings.TrimSpace(raw))
	if err != nil {
		return "", false
	}
	return addr.Unmap().String(), true
}

func cleanHostname(h string) string {
	h = strings.TrimSpace(h)
	h = strings.TrimSuffix(h, ".")
	return strings.ToLower(h)
}

// FromCertificate extracts a hostname from a TLS certificate's SAN DNS names (or CN fallback),
// tagging it with source "certificado" and confidence "aproximada".
func FromCertificate(cert *model.CertInfo) ResolvedName {
	if cert == nil {
		return ResolvedName{}
	}
	for _, dns := range cert.DNSNames {
		if h := cleanHostname(dns); IsValidDNSName(h) && !IsReservedName(h) {
			return ResolvedName{
				Hostname:   h,
				Source:     model.NameSourceCertificado,
				Confidence: model.NameConfidenceAproximada,
			}
		}
	}
	if cn := cleanHostname(cert.Subject); IsValidDNSName(cn) && !IsReservedName(cn) {
		return ResolvedName{
			Hostname:   cn,
			Source:     model.NameSourceCertificado,
			Confidence: model.NameConfidenceAproximada,
		}
	}
	return ResolvedName{}
}

// reservedTLDs are special-use top-level names (RFC 2606, RFC 6761, RFC 6762) that never
// resolve on the public Internet. A server presenting one (e.g. Google front ends answering a
// no-SNI handshake with "invalid2.invalid") is not telling us the destination's real name.
var reservedTLDs = map[string]struct{}{
	"invalid":   {},
	"test":      {},
	"example":   {},
	"localhost": {},
	"local":     {},
}

// NormalizeObservedSNI normalizes and validates an SNI value learned from passive capture.
// Invalid values (control characters, wildcards, oversized or malformed names) return "".
func NormalizeObservedSNI(raw string) string {
	h := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(raw), "."))
	if h == "" || strings.HasPrefix(h, "*.") || !IsValidDNSName(h) {
		return ""
	}
	return h
}

// IsReservedName reports whether h belongs to a special-use domain that never resolves on the
// public Internet (.invalid, .test, .example, .localhost, .local), case-insensitively and with
// or without a trailing dot. Only the last label is checked, so "example.com" is not reserved.
func IsReservedName(h string) bool {
	h = cleanHostname(h)
	if h == "" {
		return false
	}
	tld := h
	if i := strings.LastIndexByte(h, '.'); i >= 0 {
		tld = h[i+1:]
	}
	_, reserved := reservedTLDs[tld]
	return reserved
}

// IsValidDNSName reports whether h is a syntactically valid DNS host name (RFC 1123):
// dot-separated labels of 1-63 letters, digits or hyphens, not starting or ending with a
// hyphen, at most 253 characters, optionally prefixed by a single "*." wildcard. Certificate
// SAN/CN values are chosen by the remote server, so anything else (e.g. spreadsheet formulas
// or markup) is rejected before it can become a destination hostname.
func IsValidDNSName(h string) bool {
	h = strings.TrimPrefix(h, "*.")
	if h == "" || len(h) > 253 {
		return false
	}
	for _, label := range strings.Split(h, ".") {
		if len(label) == 0 || len(label) > 63 {
			return false
		}
		if label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			isAlnum := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
			if !isAlnum && c != '-' {
				return false
			}
		}
	}
	return true
}
