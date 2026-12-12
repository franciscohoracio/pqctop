//go:build darwin

package capture

import (
	"errors"
	"fmt"
	"net"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

const (
	darwinBPFBufferLen = 2 * 1024 * 1024 // 2 MiB per design D3/D4
	darwinMaxBPFDevs   = 256
)

type darwinBPFSource struct {
	ifaceName string
	tcpPorts  []uint16
	quicPorts []uint16

	mu     sync.Mutex
	fd     int
	closed bool
	dlt    LinkType
	bufLen int
	buf    []byte
	queue  []RawPacket
}

func defaultOpenSources(cfg ManagerConfig) ([]Source, error) {
	ifaces, _ := EligibleInterfaces()
	if len(ifaces) == 0 {
		return nil, &UnavailableError{
			Reason:       "no se encontraron interfaces de red activas para captura",
			Instructions: PermissionInstructions("darwin"),
		}
	}

	tcpPorts := append([]uint16(nil), cfg.TLSPorts...)
	tcpPorts = append(tcpPorts, cfg.SSHPorts...)
	if len(tcpPorts) == 0 {
		tcpPorts = []uint16{443, 8443, 993, 995, 465, 636, 853, 5223, 22}
	}
	quicPorts := append([]uint16(nil), cfg.QUICPorts...)
	if len(quicPorts) == 0 {
		quicPorts = []uint16{443}
	}

	var sources []Source
	var permDenied bool
	var lastErr error

	for _, iface := range ifaces {
		src := &darwinBPFSource{
			ifaceName: iface.Name,
			tcpPorts:  tcpPorts,
			quicPorts: quicPorts,
			fd:        -1,
		}
		if err := src.Open(); err != nil {
			if errors.Is(err, syscall.EACCES) || errors.Is(err, syscall.EPERM) {
				permDenied = true
				lastErr = err
				break
			}
			lastErr = err
			continue
		}
		sources = append(sources, src)
	}

	if len(sources) == 0 {
		if permDenied {
			return nil, &UnavailableError{
				Reason:       "sin permiso de lectura en /dev/bpf* (EACCES)",
				Instructions: PermissionInstructions("darwin"),
			}
		}
		reason := "no se pudo abrir ningún dispositivo /dev/bpf*"
		if lastErr != nil {
			reason = fmt.Sprintf("error abriendo /dev/bpf*: %v", lastErr)
		}
		return nil, &UnavailableError{
			Reason:       reason,
			Instructions: PermissionInstructions("darwin"),
		}
	}

	return sources, nil
}

func openAvailableBPFDevice() (int, error) {
	var lastErr error
	for i := 0; i < darwinMaxBPFDevs; i++ {
		path := fmt.Sprintf("/dev/bpf%d", i)
		fd, err := unix.Open(path, unix.O_RDONLY|unix.O_CLOEXEC, 0)
		if err == nil {
			return fd, nil
		}
		if errors.Is(err, syscall.EBUSY) {
			continue
		}
		lastErr = err
		if errors.Is(err, syscall.EACCES) || errors.Is(err, syscall.EPERM) {
			return -1, err
		}
		if errors.Is(err, syscall.ENOENT) {
			break
		}
	}
	if lastErr == nil {
		lastErr = errors.New("todos los dispositivos /dev/bpf* están ocupados")
	}
	return -1, lastErr
}

func (s *darwinBPFSource) Open() error {
	fd, err := openAvailableBPFDevice()
	if err != nil {
		return err
	}

	// Try setting 2 MiB BPF buffer, falling back to smaller sizes if kernel max is lower.
	bufLen := darwinBPFBufferLen
	for _, tryLen := range []int{darwinBPFBufferLen, 512 * 1024, 256 * 1024, 65536} {
		actual, setErr := unix.IoctlGetInt(fd, unix.BIOCSBLEN)
		_ = actual
		if setErr = setBPFInt(fd, unix.BIOCSBLEN, tryLen); setErr == nil {
			bufLen = tryLen
			break
		}
	}
	if actual, err := unix.IoctlGetInt(fd, unix.BIOCGBLEN); err == nil && actual > 0 {
		bufLen = actual
	}

	// Bind BPF descriptor to interface (BIOCSETIF).
	if err := setBPFInterface(fd, s.ifaceName); err != nil {
		_ = unix.Close(fd)
		return fmt.Errorf("BIOCSETIF(%s): %w", s.ifaceName, err)
	}

	// Enable immediate mode so handshake packets are delivered without waiting for buffer fill.
	if err := setBPFInt(fd, unix.BIOCIMMEDIATE, 1); err != nil {
		_ = unix.Close(fd)
		return fmt.Errorf("BIOCIMMEDIATE: %w", err)
	}

	// Set a short read timeout (250ms) so Close() unblocks cleanly.
	tv := unix.Timeval{Sec: 0, Usec: 250000}
	if err := setBPFTimeval(fd, unix.BIOCSRTIMEOUT, &tv); err != nil {
		// Non-fatal; Close() still closes the fd.
		_ = err
	}

	// Query data link type (EN10MB, NULL, RAW).
	dltVal, err := unix.IoctlGetInt(fd, unix.BIOCGDLT)
	if err != nil {
		_ = unix.Close(fd)
		return fmt.Errorf("BIOCGDLT: %w", err)
	}
	lt := mapDarwinDLT(dltVal)
	if lt == LinkTypeUnknown {
		_ = unix.Close(fd)
		return fmt.Errorf("DLT no soportado (%d) en %s", dltVal, s.ifaceName)
	}

	// Attach kernel BPF filter (design D4).
	insns := BuildBPFFilter(lt, s.tcpPorts, s.quicPorts)
	bpfInsns := make([]unix.BpfInsn, len(insns))
	for i, ins := range insns {
		bpfInsns[i] = unix.BpfInsn{
			Code: ins.Code,
			Jt:   ins.Jt,
			Jf:   ins.Jf,
			K:    ins.K,
		}
	}
	prog := unix.BpfProgram{
		Len:   uint32(len(bpfInsns)),
		Insns: &bpfInsns[0],
	}
	if _, _, errno := unix.Syscall(unix.SYS_IOCTL, uintptr(fd), uintptr(unix.BIOCSETF), uintptr(unsafe.Pointer(&prog))); errno != 0 {
		_ = unix.Close(fd)
		return fmt.Errorf("BIOCSETF(%s): %w", s.ifaceName, errno)
	}

	s.fd = fd
	s.dlt = lt
	s.bufLen = bufLen
	s.buf = make([]byte, bufLen)
	return nil
}

func (s *darwinBPFSource) ReadPacket() (RawPacket, error) {
	for {
		if len(s.queue) > 0 {
			pkt := s.queue[0]
			s.queue = s.queue[1:]
			return pkt, nil
		}

		s.mu.Lock()
		if s.closed || s.fd < 0 {
			s.mu.Unlock()
			return RawPacket{}, net.ErrClosed
		}
		fd := s.fd
		s.mu.Unlock()

		n, err := unix.Read(fd, s.buf)
		if err != nil {
			if errors.Is(err, syscall.EINTR) || errors.Is(err, syscall.EAGAIN) {
				continue
			}
			s.mu.Lock()
			closed := s.closed
			s.mu.Unlock()
			if closed {
				return RawPacket{}, net.ErrClosed
			}
			return RawPacket{}, err
		}
		if n == 0 {
			continue
		}

		s.queue = s.queue[:0]
		ParseBPFBuffer(s.buf[:n], func(pkt []byte, ts time.Time) {
			// Skip zero-payload TCP segments (e.g. pure ACKs) before heap allocation.
			if parsed, ok := ParsePacket(pkt, s.dlt); !ok || len(parsed.Payload) == 0 {
				return
			}
			cp := make([]byte, len(pkt))
			copy(cp, pkt)
			s.queue = append(s.queue, RawPacket{
				Data:       cp,
				LinkType:   s.dlt,
				CapturedAt: ts,
				Interface:  s.ifaceName,
				Direction:  DirUnknown,
			})
		})
	}
}

func (s *darwinBPFSource) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil
	}
	s.closed = true
	if s.fd >= 0 {
		err := unix.Close(s.fd)
		s.fd = -1
		return err
	}
	return nil
}

func (s *darwinBPFSource) LinkType() LinkType {
	return s.dlt
}

func (s *darwinBPFSource) Interface() string {
	return s.ifaceName
}

func mapDarwinDLT(dlt int) LinkType {
	switch dlt {
	case unix.DLT_EN10MB:
		return LinkTypeEthernet
	case unix.DLT_NULL, unix.DLT_LOOP:
		return LinkTypeNull
	case unix.DLT_RAW:
		return LinkTypeRaw
	default:
		return LinkTypeUnknown
	}
}

func setBPFInt(fd int, req uint, val int) error {
	v := uint32(val)
	_, _, errno := unix.Syscall(unix.SYS_IOCTL, uintptr(fd), uintptr(req), uintptr(unsafe.Pointer(&v)))
	if errno != 0 {
		return errno
	}
	return nil
}

func setBPFInterface(fd int, name string) error {
	var ifr [32]byte // struct ifreq: 16-byte ifr_name + 16-byte sockaddr
	copy(ifr[:15], name)
	_, _, errno := unix.Syscall(unix.SYS_IOCTL, uintptr(fd), uintptr(unix.BIOCSETIF), uintptr(unsafe.Pointer(&ifr[0])))
	if errno != 0 {
		return errno
	}
	return nil
}

func setBPFTimeval(fd int, req uint, tv *unix.Timeval) error {
	_, _, errno := unix.Syscall(unix.SYS_IOCTL, uintptr(fd), uintptr(req), uintptr(unsafe.Pointer(tv)))
	if errno != 0 {
		return errno
	}
	return nil
}
