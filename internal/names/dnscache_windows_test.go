//go:build windows

package names

import (
	"context"
	"net"
	"net/netip"
	"testing"
	"time"

	"golang.org/x/sys/windows"

	"pqc-monitor/internal/model"
)

func TestWindowsDNSCacheIntegration(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	const targetHost = "github.com"

	// Populate the Windows DNS Client cache via DnsQuery_W and Go's resolver.
	var recs *windows.DNSRecord
	if err := windows.DnsQuery(targetHost, windows.DNS_TYPE_A, 0, nil, &recs, nil); err == nil && recs != nil {
		windows.DnsRecordListFree(recs, dnsFreeRecordList)
	}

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

	// Also accept any cached IP already associated with targetHost in the Windows DNS cache
	// (e.g. if round-robin DNS returned another A record for github.com).
	for ip, host := range rawCache {
		if host == targetHost {
			got := r.Resolve(ctx, ip)
			if got.Source == model.NameSourceDNSCache && got.Confidence == model.NameConfidenceAlta && got.Hostname == targetHost {
				return
			}
		}
	}

	t.Fatalf("resolved %s to %v, but none of its IPs appeared in Windows DNS cache (cache=%v)", targetHost, addrs, rawCache)
}
