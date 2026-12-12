//go:build linux

package capture

import (
	"errors"
	"fmt"
	"net"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

type linuxAFPacketSource struct {
	tcpPorts  []uint16
	quicPorts []uint16
	ifNames   map[int]string

	mu     sync.Mutex
	fd     int
	closed bool
	buf    []byte
}

func htons(v uint16) uint16 {
	return (v<<8)&0xff00 | v>>8
}

func defaultOpenSources(cfg ManagerConfig) ([]Source, error) {
	ifaces, _ := EligibleInterfaces()
	ifNames := make(map[int]string, len(ifaces))
	var names []string
	for _, iface := range ifaces {
		ifNames[iface.Index] = iface.Name
		names = append(names, iface.Name)
	}
	if len(names) == 0 {
		names = []string{"any"}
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

	src := &linuxAFPacketSource{
		tcpPorts:  tcpPorts,
		quicPorts: quicPorts,
		ifNames:   ifNames,
		fd:        -1,
	}
	if err := src.Open(); err != nil {
		if errors.Is(err, syscall.EPERM) || errors.Is(err, syscall.EACCES) {
			return nil, &UnavailableError{
				Reason:       "falta la capacidad cap_net_raw para abrir socket AF_PACKET (EPERM)",
				Instructions: PermissionInstructions("linux"),
			}
		}
		return nil, &UnavailableError{
			Reason:       fmt.Sprintf("error abriendo socket AF_PACKET: %v", err),
			Instructions: PermissionInstructions("linux"),
		}
	}
	return []Source{src}, nil
}

func (s *linuxAFPacketSource) Open() error {
	proto := int(htons(unix.ETH_P_ALL))
	fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, proto)
	if err != nil {
		return err
	}

	// Increase receive buffer to 2 MiB (best effort).
	_ = unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_RCVBUF, 2*1024*1024)

	// Set a 250ms read timeout so Close() exits cleanly.
	tv := unix.Timeval{Sec: 0, Usec: 250000}
	_ = unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &tv)

	// Attach classic BPF filter on L3 payload (SOCK_DGRAM delivers LinkTypeRaw).
	insns := BuildBPFFilter(LinkTypeRaw, s.tcpPorts, s.quicPorts)
	filters := make([]unix.SockFilter, len(insns))
	for i, ins := range insns {
		filters[i] = unix.SockFilter{
			Code: ins.Code,
			Jt:   ins.Jt,
			Jf:   ins.Jf,
			K:    ins.K,
		}
	}
	fprog := unix.SockFprog{
		Len:    uint16(len(filters)),
		Filter: &filters[0],
	}
	if err := unix.SetsockoptSockFprog(fd, unix.SOL_SOCKET, unix.SO_ATTACH_FILTER, &fprog); err != nil {
		_ = unix.Close(fd)
		return fmt.Errorf("SO_ATTACH_FILTER: %w", err)
	}

	s.fd = fd
	s.buf = make([]byte, 65536)
	return nil
}

func (s *linuxAFPacketSource) ReadPacket() (RawPacket, error) {
	for {
		s.mu.Lock()
		if s.closed || s.fd < 0 {
			s.mu.Unlock()
			return RawPacket{}, net.ErrClosed
		}
		fd := s.fd
		s.mu.Unlock()

		n, from, err := unix.Recvfrom(fd, s.buf, 0)
		if err != nil {
			if errors.Is(err, syscall.EINTR) || errors.Is(err, syscall.EAGAIN) || errors.Is(err, syscall.EWOULDBLOCK) {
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
		if n <= 0 {
			continue
		}

		dir := DirIncoming
		ifaceName := "any"
		if sll, ok := from.(*unix.SockaddrLinklayer); ok {
			if sll.Pkttype == unix.PACKET_OUTGOING {
				dir = DirOutgoing
			}
			if name, known := s.ifNames[sll.Ifindex]; known {
				ifaceName = name
			} else if len(s.ifNames) > 0 {
				// Ignore loopback or ineligible interface traffic.
				continue
			}
		}

		cp := make([]byte, n)
		copy(cp, s.buf[:n])
		return RawPacket{
			Data:       cp,
			LinkType:   LinkTypeRaw,
			CapturedAt: time.Now().UTC(),
			Interface:  ifaceName,
			Direction:  dir,
		}, nil
	}
}

func (s *linuxAFPacketSource) Close() error {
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

func (s *linuxAFPacketSource) LinkType() LinkType {
	return LinkTypeRaw
}

func (s *linuxAFPacketSource) Interface() string {
	return "any"
}
