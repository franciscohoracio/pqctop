//go:build windows

package capture

import (
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

type wpcapLib struct {
	dll              *windows.DLL
	findalldevs      *windows.Proc
	freealldevs      *windows.Proc
	openLive         *windows.Proc
	datalink         *windows.Proc
	compile          *windows.Proc
	setfilter        *windows.Proc
	freecode         *windows.Proc
	nextEx           *windows.Proc
	closeProc        *windows.Proc
}

// pcapIf matches Npcap's struct pcap_if (64-bit Windows layout).
type pcapIf struct {
	Next        *pcapIf
	Name        *byte
	Description *byte
	Addresses   uintptr
	Flags       uint32
}

// pcapPkthdr matches Npcap's struct pcap_pkthdr on Windows (tv_sec/tv_usec are 32-bit longs).
type pcapPkthdr struct {
	Sec    int32
	Usec   int32
	Caplen uint32
	Len    uint32
}

type bpfProgramWin struct {
	Len   uint32
	_     uint32 // 64-bit alignment padding before pointer
	Insns uintptr
}

type windowsNpcapSource struct {
	lib       *wpcapLib
	devName   string
	ifaceName string
	filterExp string

	mu     sync.Mutex
	handle uintptr
	closed bool
	dlt    LinkType
}

func loadWpcap() (*wpcapLib, error) {
	sysRoot := os.Getenv("SystemRoot")
	if sysRoot == "" {
		sysRoot = `C:\Windows`
	}
	npcapDir := filepath.Join(sysRoot, "System32", "Npcap")
	dllPath := filepath.Join(npcapDir, "wpcap.dll")
	if _, err := os.Stat(dllPath); err != nil {
		return nil, &UnavailableError{
			Reason:       "Npcap no instalado",
			Instructions: PermissionInstructions("windows"),
		}
	}
	// Ensure Packet.dll in the Npcap directory can be resolved by wpcap.dll.
	_ = windows.SetDllDirectory(npcapDir)

	dll, err := windows.LoadDLL(dllPath)
	if err != nil {
		return nil, &UnavailableError{
			Reason:       "Npcap no instalado",
			Instructions: PermissionInstructions("windows"),
		}
	}

	find := func(name string) (*windows.Proc, error) {
		p, err := dll.FindProc(name)
		if err != nil {
			return nil, err
		}
		return p, nil
	}

	lib := &wpcapLib{dll: dll}
	if lib.findalldevs, err = find("pcap_findalldevs"); err != nil {
		return nil, err
	}
	if lib.freealldevs, err = find("pcap_freealldevs"); err != nil {
		return nil, err
	}
	if lib.openLive, err = find("pcap_open_live"); err != nil {
		return nil, err
	}
	if lib.datalink, err = find("pcap_datalink"); err != nil {
		return nil, err
	}
	if lib.compile, err = find("pcap_compile"); err != nil {
		return nil, err
	}
	if lib.setfilter, err = find("pcap_setfilter"); err != nil {
		return nil, err
	}
	if lib.freecode, err = find("pcap_freecode"); err != nil {
		return nil, err
	}
	if lib.nextEx, err = find("pcap_next_ex"); err != nil {
		return nil, err
	}
	if lib.closeProc, err = find("pcap_close"); err != nil {
		return nil, err
	}
	return lib, nil
}

func defaultOpenSources(cfg ManagerConfig) ([]Source, error) {
	lib, err := loadWpcap()
	if err != nil {
		return nil, err
	}

	var alldevs *pcapIf
	errBuf := make([]byte, 256)
	ret, _, _ := lib.findalldevs.Call(
		uintptr(unsafe.Pointer(&alldevs)),
		uintptr(unsafe.Pointer(&errBuf[0])),
	)
	if int32(ret) != 0 || alldevs == nil {
		return nil, &UnavailableError{
			Reason:       "Npcap restringido a administradores",
			Instructions: PermissionInstructions("windows"),
		}
	}
	defer lib.freealldevs.Call(uintptr(unsafe.Pointer(alldevs)))

	filterExp := buildNpcapFilterExpr(cfg)
	var sources []Source
	var openFailed bool

	for dev := alldevs; dev != nil; dev = dev.Next {
		// Skip loopback devices (PCAP_IF_LOOPBACK = 0x1) and devices without addresses.
		if dev.Flags&0x1 != 0 || dev.Addresses == 0 || dev.Name == nil {
			continue
		}
		devName := cStringToGo(dev.Name)
		desc := cStringToGo(dev.Description)
		if desc == "" {
			desc = devName
		}
		src := &windowsNpcapSource{
			lib:       lib,
			devName:   devName,
			ifaceName: desc,
			filterExp: filterExp,
		}
		if err := src.Open(); err != nil {
			openFailed = true
			continue
		}
		sources = append(sources, src)
	}

	if len(sources) == 0 {
		reason := "Npcap restringido a administradores"
		if !openFailed {
			reason = "no se encontraron adaptadores de red elegibles en Npcap"
		}
		return nil, &UnavailableError{
			Reason:       reason,
			Instructions: PermissionInstructions("windows"),
		}
	}
	return sources, nil
}

func (s *windowsNpcapSource) Open() error {
	nameBytes := append([]byte(s.devName), 0)
	errBuf := make([]byte, 256)
	// pcap_open_live(device, snaplen=65535, promisc=0, to_ms=200, errbuf)
	handle, _, _ := s.lib.openLive.Call(
		uintptr(unsafe.Pointer(&nameBytes[0])),
		uintptr(65535),
		uintptr(0),
		uintptr(200),
		uintptr(unsafe.Pointer(&errBuf[0])),
	)
	if handle == 0 {
		return fmt.Errorf("pcap_open_live(%s): %s", s.devName, cStringToGo(&errBuf[0]))
	}

	dltRet, _, _ := s.lib.datalink.Call(handle)
	lt := mapNpcapDLT(int(int32(dltRet)))
	if lt == LinkTypeUnknown {
		s.lib.closeProc.Call(handle)
		return fmt.Errorf("DLT no soportado (%d)", int32(dltRet))
	}

	if s.filterExp != "" {
		var prog bpfProgramWin
		expBytes := append([]byte(s.filterExp), 0)
		// pcap_compile(p, &fp, str, optimize=1, netmask=0xffffffff)
		rc, _, _ := s.lib.compile.Call(
			handle,
			uintptr(unsafe.Pointer(&prog)),
			uintptr(unsafe.Pointer(&expBytes[0])),
			uintptr(1),
			uintptr(0xffffffff),
		)
		if int32(rc) == 0 {
			_, _, _ = s.lib.setfilter.Call(handle, uintptr(unsafe.Pointer(&prog)))
			_, _, _ = s.lib.freecode.Call(uintptr(unsafe.Pointer(&prog)))
		}
	}

	s.handle = handle
	s.dlt = lt
	return nil
}

func (s *windowsNpcapSource) ReadPacket() (RawPacket, error) {
	for {
		s.mu.Lock()
		if s.closed || s.handle == 0 {
			s.mu.Unlock()
			return RawPacket{}, net.ErrClosed
		}
		h := s.handle
		s.mu.Unlock()

		var hdr *pcapPkthdr
		var dataPtr *byte
		rc, _, _ := s.lib.nextEx.Call(
			h,
			uintptr(unsafe.Pointer(&hdr)),
			uintptr(unsafe.Pointer(&dataPtr)),
		)
		switch int32(rc) {
		case 1:
			if hdr == nil || dataPtr == nil || hdr.Caplen == 0 {
				continue
			}
			n := int(hdr.Caplen)
			if n > 65535 {
				n = 65535
			}
			srcSlice := unsafe.Slice(dataPtr, n)
			cp := make([]byte, n)
			copy(cp, srcSlice)
			return RawPacket{
				Data:       cp,
				LinkType:   s.dlt,
				CapturedAt: time.Unix(int64(hdr.Sec), int64(hdr.Usec)*1000).UTC(),
				Interface:  s.ifaceName,
				Direction:  DirUnknown,
			}, nil
		case 0:
			// Read timeout expired; loop to check closed state.
			continue
		default:
			s.mu.Lock()
			closed := s.closed
			s.mu.Unlock()
			if closed {
				return RawPacket{}, net.ErrClosed
			}
			return RawPacket{}, fmt.Errorf("pcap_next_ex devolvió %d", int32(rc))
		}
	}
}

func (s *windowsNpcapSource) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil
	}
	s.closed = true
	if s.handle != 0 {
		s.lib.closeProc.Call(s.handle)
		s.handle = 0
	}
	return nil
}

func (s *windowsNpcapSource) LinkType() LinkType {
	return s.dlt
}

func (s *windowsNpcapSource) Interface() string {
	return s.ifaceName
}

func mapNpcapDLT(dlt int) LinkType {
	switch dlt {
	case 1:
		return LinkTypeEthernet
	case 0:
		return LinkTypeNull
	case 12, 101:
		return LinkTypeRaw
	default:
		return LinkTypeUnknown
	}
}

func buildNpcapFilterExpr(cfg ManagerConfig) string {
	tcpPorts := append([]uint16(nil), cfg.TLSPorts...)
	tcpPorts = append(tcpPorts, cfg.SSHPorts...)
	if len(tcpPorts) == 0 {
		tcpPorts = []uint16{443, 8443, 993, 995, 465, 636, 853, 5223, 22}
	}
	quicPorts := append([]uint16(nil), cfg.QUICPorts...)
	if len(quicPorts) == 0 {
		quicPorts = []uint16{443}
	}
	var parts []string
	if len(tcpPorts) > 0 {
		var pExpr []string
		for _, p := range uniqueSortedPorts(tcpPorts) {
			pExpr = append(pExpr, fmt.Sprintf("port %d", p))
		}
		parts = append(parts, fmt.Sprintf("(tcp and (%s))", strings.Join(pExpr, " or ")))
	}
	if len(quicPorts) > 0 {
		var pExpr []string
		for _, p := range uniqueSortedPorts(quicPorts) {
			pExpr = append(pExpr, fmt.Sprintf("port %d", p))
		}
		parts = append(parts, fmt.Sprintf("(udp and (%s) and (udp[8] & 0xf0 == 0xc0))", strings.Join(pExpr, " or ")))
	}
	return strings.Join(parts, " or ")
}

func cStringToGo(p *byte) string {
	if p == nil {
		return ""
	}
	var b []byte
	for i := uintptr(0); i < 512; i++ {
		c := *(*byte)(unsafe.Add(unsafe.Pointer(p), i))
		if c == 0 {
			break
		}
		b = append(b, c)
	}
	return string(b)
}
