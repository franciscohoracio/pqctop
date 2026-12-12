//go:build windows

package names

import (
	"context"
	"net"
	"net/netip"
	"testing"
	"time"

	"pqc-monitor/internal/model"
)

func TestWindowsDNSCacheIntegration(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	const targetHost = "example.com"
	addrs, err := net.DefaultResolver.LookupIPAddr(ctx, targetHost)
	if err != nil || len(addrs) == 0 {
		t.Skipf("cannot resolve %s in this environment: %v", targetHost, err)
	}

	rawCache := readSystemDNSCache()
	t.Logf("readSystemDNSCache returned %d IP mappings", len(rawCache))

	r := NewResolver()
	r.RefreshDNSCache()

	for _, a := range addrs {
		addr, ok := netip.AddrFromSlice(a.IP)
		if !ok {
			continue
		}
		ip := addr.Unmap().String()
		got := r.Resolve(ctx, ip)
		if got.Source == model.NameSourceDNSCache && got.Confidence == model.NameConfidenceAlta && got.Hostname == targetHost {
			return
		}
	}

	t.Fatalf("resolved %s to %v, but none of its IPs appeared in Windows DNS cache (cache=%v)", targetHost, addrs, rawCache)
}
