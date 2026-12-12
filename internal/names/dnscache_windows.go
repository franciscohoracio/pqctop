//go:build windows

package names

import (
	"net/netip"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	dnsQueryNoWireQuery uint32 = 0x00000010
	dnsFreeFlat         uint32 = 0
	dnsFreeRecordList   uint32 = 1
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

type cachedNameTypes struct {
	hasA    bool
	hasAAAA bool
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

	var head *dnsCacheEntry
	r1, _, _ := procDnsGetCacheDataTable.Call(uintptr(unsafe.Pointer(&head)))
	if r1 == 0 || head == nil {
		return nil
	}

	names := make(map[string]cachedNameTypes)
	for entry := head; entry != nil; {
		next := entry.Next
		if entry.Name != nil {
			host := cleanHostname(windows.UTF16PtrToString(entry.Name))
			if host != "" {
				t := names[host]
				switch entry.Type {
				case windows.DNS_TYPE_A:
					t.hasA = true
					names[host] = t
				case windows.DNS_TYPE_AAAA:
					t.hasAAAA = true
					names[host] = t
				}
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

	if len(names) == 0 {
		return nil
	}

	out := make(map[string]string, len(names))
	for host, types := range names {
		if types.hasA {
			queryCachedRecords(host, windows.DNS_TYPE_A, out)
		}
		if types.hasAAAA {
			queryCachedRecords(host, windows.DNS_TYPE_AAAA, out)
		}
	}
	return out
}

func queryCachedRecords(host string, qtype uint16, out map[string]string) {
	var records *windows.DNSRecord
	err := windows.DnsQuery(host, qtype, dnsQueryNoWireQuery, nil, &records, nil)
	if err != nil || records == nil {
		return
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
