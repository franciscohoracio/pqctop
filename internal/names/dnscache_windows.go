//go:build windows

package names

import (
	"net/netip"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	dnsQueryNoWireQuery         uint32 = 0x00000010
	dnsQueryDontResetTTLValues  uint32 = 0x00100000
	dnsQueryNoNetBT             uint32 = 0x00000080
	dnsFreeFlat                 uint32 = 0
	dnsFreeRecordList           uint32 = 1
)

var (
	dnsapiDLL                = windows.NewLazySystemDLL("dnsapi.dll")
	procDnsGetCacheDataTable = dnsapiDLL.NewProc("DnsGetCacheDataTable")
	procDnsFree              = dnsapiDLL.NewProc("DnsFree")
)

// dnsCacheEntry mirrors the undocumented Windows DNS_CACHE_ENTRY structure.
type dnsCacheEntry struct {
	Next       *dnsCacheEntry
	Name       *uint16
	Type       uint16
	DataLength uint16
	Flags      uint32
}

// readSystemDNSCache queries the Windows DNS Client cache without generating network traffic.
// If dnsapi.dll or DnsGetCacheDataTable is unavailable, it falls back silently returning nil.
func readSystemDNSCache() map[string]string {
	if err := dnsapiDLL.Load(); err != nil {
		return nil
	}
	if err := procDnsGetCacheDataTable.Find(); err != nil {
		return nil
	}
	canFree := procDnsFree.Find() == nil

	// Allocate a full 24-byte root DNS_CACHE_ENTRY so DnsGetCacheDataTable safely writes Next.
	var root dnsCacheEntry
	r1, _, _ := procDnsGetCacheDataTable.Call(uintptr(unsafe.Pointer(&root)))
	if r1 == 0 || root.Next == nil {
		return nil
	}

	hosts := make(map[string]struct{})
	for entry := root.Next; entry != nil; {
		next := entry.Next
		if entry.Name != nil {
			if host := cleanHostname(windows.UTF16PtrToString(entry.Name)); host != "" {
				hosts[host] = struct{}{}
			}
		}
		if canFree {
			if entry.Name != nil {
				_, _, _ = procDnsFree.Call(uintptr(unsafe.Pointer(entry.Name)), uintptr(dnsFreeFlat))
			}
			_, _, _ = procDnsFree.Call(uintptr(unsafe.Pointer(entry)), uintptr(dnsFreeFlat))
		}
		entry = next
	}

	if len(hosts) == 0 {
		return nil
	}

	out := make(map[string]string, len(hosts))
	for host := range hosts {
		queryCachedRecords(host, windows.DNS_TYPE_A, out)
		queryCachedRecords(host, windows.DNS_TYPE_AAAA, out)
	}
	return out
}

func queryCachedRecords(host string, qtype uint16, out map[string]string) {
	var records *windows.DNSRecord
	opts := dnsQueryNoWireQuery | dnsQueryDontResetTTLValues | dnsQueryNoNetBT
	err := windows.DnsQuery(host, qtype, opts, nil, &records, nil)
	if err != nil || records == nil {
		// Fallback to plain DNS_QUERY_NO_WIRE_QUERY if extended flags are rejected.
		err = windows.DnsQuery(host, qtype, dnsQueryNoWireQuery, nil, &records, nil)
		if err != nil || records == nil {
			return
		}
	}
	defer windows.DnsRecordListFree(records, dnsFreeRecordList)

	for rec := records; rec != nil; rec = rec.Next {
		switch rec.Type {
		case windows.DNS_TYPE_A:
			if rec.Length >= 4 {
				var b [4]byte
				copy(b[:], rec.Data[:4])
				ip := netip.AddrFrom4(b).String()
				if _, exists := out[ip]; !exists {
					out[ip] = host
				}
			}
		case windows.DNS_TYPE_AAAA:
			if rec.Length >= 16 {
				var b [16]byte
				copy(b[:], rec.Data[:16])
				ip := netip.AddrFrom16(b).String()
				if _, exists := out[ip]; !exists {
					out[ip] = host
				}
			}
		}
	}
}
