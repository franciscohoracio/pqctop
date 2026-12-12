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

	mu       sync.RWMutex
	dnsCache map[string]string
	ptrCache map[string]ptrCacheEntry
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
		if clean == "" {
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

// Resolve looks up a hostname for ip, checking the OS DNS cache first (alta) and then
// forward-validated PTR resolution (aproximada). Returns an empty ResolvedName if none validates.
func (r *Resolver) Resolve(ctx context.Context, rawIP string) ResolvedName {
	ip, ok := normalizeIP(rawIP)
	if !ok {
		return ResolvedName{}
	}

	// 1. OS DNS cache (Windows): high confidence.
	r.mu.RLock()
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
		if candidate == "" {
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
		if h := cleanHostname(dns); IsValidDNSName(h) {
			return ResolvedName{
				Hostname:   h,
				Source:     model.NameSourceCertificado,
				Confidence: model.NameConfidenceAproximada,
			}
		}
	}
	if cn := cleanHostname(cert.Subject); IsValidDNSName(cn) {
		return ResolvedName{
			Hostname:   cn,
			Source:     model.NameSourceCertificado,
			Confidence: model.NameConfidenceAproximada,
		}
	}
	return ResolvedName{}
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
