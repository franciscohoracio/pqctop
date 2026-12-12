package names

import (
	"context"
	"errors"
	"net"
	"strings"
	"testing"
	"time"

	"pqc-monitor/internal/model"
)

type fakeBackend struct {
	ptr     map[string][]string
	forward map[string][]net.IPAddr
	ptrErr  error
	fwdErr  error
}

func (f *fakeBackend) LookupAddr(ctx context.Context, addr string) ([]string, error) {
	if f.ptrErr != nil {
		return nil, f.ptrErr
	}
	return f.ptr[addr], nil
}

func (f *fakeBackend) LookupIPAddr(ctx context.Context, host string) ([]net.IPAddr, error) {
	if f.fwdErr != nil {
		return nil, f.fwdErr
	}
	return f.forward[host], nil
}

func TestResolverValidatedPTR(t *testing.T) {
	backend := &fakeBackend{
		ptr: map[string][]string{
			"1.1.1.1": {"one.one.one.one."},
		},
		forward: map[string][]net.IPAddr{
			"one.one.one.one": {{IP: net.ParseIP("1.1.1.1")}},
		},
	}

	r := NewResolver(
		WithLookupBackend(backend),
		WithDNSCacheReader(func() map[string]string { return nil }),
	)

	got := r.Resolve(context.Background(), "1.1.1.1")
	if got.Hostname != "one.one.one.one" {
		t.Fatalf("Hostname = %q, want %q", got.Hostname, "one.one.one.one")
	}
	if got.Source != model.NameSourcePTR {
		t.Errorf("Source = %q, want %q", got.Source, model.NameSourcePTR)
	}
	if got.Confidence != model.NameConfidenceAproximada {
		t.Errorf("Confidence = %q, want %q", got.Confidence, model.NameConfidenceAproximada)
	}
}

func TestResolverUnvalidatedPTRDiscarded(t *testing.T) {
	backend := &fakeBackend{
		ptr: map[string][]string{
			"203.0.113.5": {"spoofed.example.com."},
		},
		forward: map[string][]net.IPAddr{
			// Resolves to a different IP -> must be discarded.
			"spoofed.example.com": {{IP: net.ParseIP("198.51.100.99")}},
		},
	}

	r := NewResolver(
		WithLookupBackend(backend),
		WithDNSCacheReader(func() map[string]string { return nil }),
	)

	got := r.Resolve(context.Background(), "203.0.113.5")
	if got.Hostname != "" || got.Source != "" || got.Confidence != "" {
		t.Fatalf("expected unvalidated PTR to be discarded, got %+v", got)
	}
}

func TestResolverPrefersDNSCacheOverPTR(t *testing.T) {
	backend := &fakeBackend{
		ptrErr: errors.New("should not call PTR when dns-cache hits"),
	}

	r := NewResolver(
		WithLookupBackend(backend),
		WithDNSCacheReader(func() map[string]string {
			return map[string]string{
				"140.82.121.4": "GitHub.com.",
			}
		}),
	)
	r.RefreshDNSCache()

	got := r.Resolve(context.Background(), "140.82.121.4")
	if got.Hostname != "github.com" {
		t.Fatalf("Hostname = %q, want %q", got.Hostname, "github.com")
	}
	if got.Source != model.NameSourceDNSCache {
		t.Errorf("Source = %q, want %q", got.Source, model.NameSourceDNSCache)
	}
	if got.Confidence != model.NameConfidenceAlta {
		t.Errorf("Confidence = %q, want %q", got.Confidence, model.NameConfidenceAlta)
	}
}

func TestResolverEdgeCasesCachingAndTimeout(t *testing.T) {
	now := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
	ptrCalls := 0
	backend := &countingBackend{
		lookupAddr: func(_ context.Context, addr string) ([]string, error) {
			ptrCalls++
			if addr == "198.51.100.10" {
				return []string{"   ", "bad.example.test.", "good.example.test."}, nil
			}
			return nil, errors.New("nxdomain")
		},
		lookupIP: func(_ context.Context, host string) ([]net.IPAddr, error) {
			if host == "bad.example.test" {
				return nil, errors.New("lookup failed")
			}
			if host == "good.example.test" {
				return []net.IPAddr{{IP: nil}, {IP: net.ParseIP("198.51.100.10")}}, nil
			}
			return nil, nil
		},
	}

	r := NewResolver(
		WithLookupBackend(backend),
		WithLookupTimeout(500*time.Millisecond),
		WithClock(func() time.Time { return now }),
		WithDNSCacheReader(func() map[string]string {
			return map[string]string{
				"not-an-ip":    "ignored.test",
				"198.51.100.1": "   ",
				"198.51.100.2": "Valid.Test.",
			}
		}),
	)
	r.RefreshDNSCache()

	// Invalid IP returns empty.
	if got := r.Resolve(context.Background(), "not-an-ip"); got != (ResolvedName{}) {
		t.Errorf("expected empty result for invalid IP, got %+v", got)
	}

	// DNS cache entry normalized.
	if got := r.Resolve(context.Background(), "198.51.100.2"); got.Hostname != "valid.test" {
		t.Errorf("expected valid.test from DNS cache, got %+v", got)
	}

	// PTR resolves via second candidate after first fails forward lookup, and caches result.
	got1 := r.Resolve(context.Background(), "198.51.100.10")
	if got1.Hostname != "good.example.test" || got1.Source != model.NameSourcePTR {
		t.Fatalf("unexpected PTR result: %+v", got1)
	}
	got2 := r.Resolve(context.Background(), "198.51.100.10")
	if got2 != got1 || ptrCalls != 1 {
		t.Errorf("expected cached PTR hit with 1 backend call, got calls=%d res=%+v", ptrCalls, got2)
	}

	// Advance clock past TTL -> re-queries backend.
	now = now.Add(defaultPTRCacheTTL + time.Minute)
	_ = r.Resolve(context.Background(), "198.51.100.10")
	if ptrCalls != 2 {
		t.Errorf("expected PTR cache expiration to trigger 2nd call, got %d", ptrCalls)
	}

	// Backend PTR error returns empty.
	if got := r.Resolve(context.Background(), "198.51.100.99"); got != (ResolvedName{}) {
		t.Errorf("expected empty result on PTR error, got %+v", got)
	}
}

type countingBackend struct {
	lookupAddr func(context.Context, string) ([]string, error)
	lookupIP   func(context.Context, string) ([]net.IPAddr, error)
}

func (b *countingBackend) LookupAddr(ctx context.Context, addr string) ([]string, error) {
	return b.lookupAddr(ctx, addr)
}

func (b *countingBackend) LookupIPAddr(ctx context.Context, host string) ([]net.IPAddr, error) {
	return b.lookupIP(ctx, host)
}

func TestFromCertificate(t *testing.T) {
	if got := FromCertificate(nil); got != (ResolvedName{}) {
		t.Errorf("FromCertificate(nil) = %+v, want empty", got)
	}

	gotSAN := FromCertificate(&model.CertInfo{
		DNSNames: []string{"  ", "API.Example.COM."},
		Subject:  "fallback.example.com",
	})
	if gotSAN.Hostname != "api.example.com" || gotSAN.Source != model.NameSourceCertificado || gotSAN.Confidence != model.NameConfidenceAproximada {
		t.Errorf("FromCertificate SAN = %+v", gotSAN)
	}

	gotCN := FromCertificate(&model.CertInfo{
		Subject: "CN-Host.Example.COM.",
	})
	if gotCN.Hostname != "cn-host.example.com" || gotCN.Source != model.NameSourceCertificado {
		t.Errorf("FromCertificate CN fallback = %+v", gotCN)
	}

	// Distinguished name containing '=' should not be treated as a bare hostname.
	if gotDN := FromCertificate(&model.CertInfo{Subject: "CN=foo,O=Bar"}); gotDN != (ResolvedName{}) {
		t.Errorf("FromCertificate DN = %+v, want empty", gotDN)
	}
}

func TestFromCertificateSkipsInvalidDNSNames(t *testing.T) {
	got := FromCertificate(&model.CertInfo{
		DNSNames: []string{`=HYPERLINK("http://evil.example","x")`, "edge.example.com"},
	})
	if got.Hostname != "edge.example.com" || got.Source != model.NameSourceCertificado {
		t.Fatalf("FromCertificate = %+v, want edge.example.com", got)
	}

	none := FromCertificate(&model.CertInfo{
		DNSNames: []string{"[click](http://evil.example)", "-bad.example.com"},
		Subject:  "<script>",
	})
	if none != (ResolvedName{}) {
		t.Fatalf("FromCertificate with no valid names = %+v, want empty (IP only)", none)
	}
}

func TestIsValidDNSName(t *testing.T) {
	cases := map[string]bool{
		"example.com":                    true,
		"*.example.com":                  true,
		"a-b.c0.example":                 true,
		"localhost":                      true,
		"-bad.example.com":               false,
		"bad-.example.com":               false,
		"*.*.example.com":                false,
		"exa mple.com":                   false,
		"=1+1":                           false,
		"example..com":                   false,
		"":                               false,
		strings.Repeat("a", 64):          false,
		strings.Repeat("a.", 127) + "aa": false,
	}
	for name, want := range cases {
		if got := IsValidDNSName(name); got != want {
			t.Errorf("IsValidDNSName(%q) = %v, want %v", name, got, want)
		}
	}
}
