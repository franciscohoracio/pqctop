package capture

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"runtime"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"pqc-monitor/internal/model"
)

const (
	// DefaultCPUWarningPktPerSec is the packet-rate threshold calibrated from sustained 443
	// download benchmarks on macOS (~11-14k pkt/s ≈ 6-7.5% CPU, 0 drops; 9k pkt/s ≈ 5% CPU).
	DefaultCPUWarningPktPerSec = 9000.0
	// DefaultCPUWarningPercent is the sustained single-core CPU threshold (5% per design D4).
	DefaultCPUWarningPercent = 5.0
)

// ErrCaptureUnavailable indicates the OS does not grant passive capture permission or lacks a required component.
var ErrCaptureUnavailable = errors.New("captura pasiva no disponible")

// Source is the OS-independent packet source interface implemented by macOS BPF,
// Linux AF_PACKET, Windows Npcap, and in-memory test fixtures.
type Source interface {
	Open() error
	ReadPacket() (RawPacket, error)
	Close() error
	LinkType() LinkType
	Interface() string
}

// SourceFactory opens all OS capture sources for the configured ports.
type SourceFactory func(cfg ManagerConfig) ([]Source, error)

// ManagerConfig configures the passive capture manager.
type ManagerConfig struct {
	TLSPorts          []uint16
	SSHPorts          []uint16
	QUICPorts         []uint16
	FlowTimeout       time.Duration
	CPUWarningPktRate float64
	SourceFactory     SourceFactory
	PreflightFunc     func() model.CapturePreflight
	Clock             func() time.Time
}

// UnavailableError carries a user-facing reason and OS-specific permission instructions.
type UnavailableError struct {
	Reason       string
	Instructions string
}

func (e *UnavailableError) Error() string {
	if e.Reason != "" {
		return e.Reason
	}
	return ErrCaptureUnavailable.Error()
}

func (e *UnavailableError) Unwrap() error {
	return ErrCaptureUnavailable
}

// Manager manages the lifecycle, sources, flow extraction, metrics, and status of optional
// passive handshake capture. Capture is disabled by default until Start is explicitly called.
type Manager struct {
	cfg ManagerConfig
	now func() time.Time

	// lifeMu serializes Start and Stop so that concurrent toggles (e.g. a double click in the
	// UI racing an HTTP request) can never open two sets of sources or orphan a reader that
	// Stop would then wait on forever. It is never taken by Status, so status reads stay
	// responsive while a source is being opened.
	lifeMu sync.Mutex

	mu           sync.Mutex
	status       model.CaptureStatus
	cancel       context.CancelFunc
	wg           sync.WaitGroup
	sources      []Source
	obsCh        chan CapturedObservation
	dnsCh        chan DNSAnswer
	onStatusFunc func(model.CaptureStatus)

	pktCount     atomic.Uint64
	droppedCount atomic.Uint64
	panicCount   atomic.Uint64
}

// NewManager creates a Manager in the "desactivada" state without opening any OS capture devices.
func NewManager(cfg ManagerConfig) *Manager {
	if cfg.Clock == nil {
		cfg.Clock = time.Now
	}
	if cfg.CPUWarningPktRate <= 0 {
		cfg.CPUWarningPktRate = DefaultCPUWarningPktPerSec
	}
	if cfg.SourceFactory == nil {
		cfg.SourceFactory = defaultOpenSources
	}
	if cfg.PreflightFunc == nil {
		cfg.PreflightFunc = CheckPreflight
	}
	return &Manager{
		cfg: cfg,
		now: cfg.Clock,
		status: model.CaptureStatus{
			State:        model.CaptureStateDesactivada,
			Instructions: PermissionInstructions(runtime.GOOS),
		},
		obsCh: make(chan CapturedObservation, 256),
		dnsCh: make(chan DNSAnswer, 256),
	}
}

// OnStatus registers an optional callback invoked whenever capture status changes.
func (m *Manager) OnStatus(fn func(model.CaptureStatus)) {
	m.mu.Lock()
	m.onStatusFunc = fn
	m.mu.Unlock()
}

// Observations returns the channel of extracted handshake observations.
func (m *Manager) Observations() <-chan CapturedObservation {
	return m.obsCh
}

// Status returns the current capture status snapshot.
func (m *Manager) Status() model.CaptureStatus {
	m.mu.Lock()
	defer m.mu.Unlock()
	cp := m.status
	if len(m.status.Interfaces) > 0 {
		cp.Interfaces = append([]string(nil), m.status.Interfaces...)
	}
	return cp
}

// Preflight performs a read-only OS capture readiness check without elevating privileges.
func (m *Manager) Preflight() model.CapturePreflight {
	if m == nil || m.cfg.PreflightFunc == nil {
		return CheckPreflight()
	}
	return m.cfg.PreflightFunc()
}

// Start opens OS capture sources (using existing permissions only, never elevating) and
// starts reading handshake metadata in memory. If unavailable, transitions to "no-disponible".
func (m *Manager) Start(ctx context.Context) model.CaptureStatus {
	m.lifeMu.Lock()
	defer m.lifeMu.Unlock()

	m.mu.Lock()
	if m.status.State == model.CaptureStateActiva {
		cp := m.status
		m.mu.Unlock()
		return cp
	}
	m.mu.Unlock()

	sources, err := m.cfg.SourceFactory(m.cfg)
	if err != nil {
		reason := err.Error()
		instructions := PermissionInstructions(runtime.GOOS)
		var unavail *UnavailableError
		if errors.As(err, &unavail) {
			if unavail.Reason != "" {
				reason = unavail.Reason
			}
			if unavail.Instructions != "" {
				instructions = unavail.Instructions
			}
		}
		st := model.CaptureStatus{
			State:        model.CaptureStateNoDisponible,
			Reason:       reason,
			Instructions: instructions,
		}
		m.setStatus(st)
		return st
	}
	if len(sources) == 0 {
		st := model.CaptureStatus{
			State:        model.CaptureStateNoDisponible,
			Reason:       "no se encontraron interfaces de red elegibles para captura",
			Instructions: PermissionInstructions(runtime.GOOS),
		}
		m.setStatus(st)
		return st
	}

	var ifaces []string
	for _, s := range sources {
		if name := s.Interface(); name != "" {
			ifaces = append(ifaces, name)
		}
	}
	sort.Strings(ifaces)

	_, localIPs := EligibleInterfaces()
	ext := NewExtractor(ExtractorConfig{
		TLSPorts:    m.cfg.TLSPorts,
		SSHPorts:    m.cfg.SSHPorts,
		QUICPorts:   m.cfg.QUICPorts,
		LocalIPs:    localIPs,
		FlowTimeout: m.cfg.FlowTimeout,
		Clock:       m.now,
	})

	runCtx, cancel := context.WithCancel(ctx)
	m.pktCount.Store(0)
	m.droppedCount.Store(0)
	m.panicCount.Store(0)

	m.mu.Lock()
	m.cancel = cancel
	m.sources = sources
	m.status = model.CaptureStatus{
		State:        model.CaptureStateActiva,
		Interfaces:   ifaces,
		Instructions: PermissionInstructions(runtime.GOOS),
	}
	cb := m.onStatusFunc
	st := m.status
	m.mu.Unlock()
	if cb != nil {
		cb(st)
	}

	pktCh := make(chan RawPacket, 1024)

	// One reader goroutine per capture source.
	for _, src := range sources {
		s := src
		m.wg.Add(1)
		go func() {
			defer m.wg.Done()
			for {
				pkt, rErr := m.readPacketSafe(s)
				if rErr != nil {
					if runCtx.Err() != nil {
						return
					}
					// Transient error or closed device; check cancellation.
					if errors.Is(rErr, net.ErrClosed) {
						return
					}
					select {
					case <-runCtx.Done():
						return
					case <-time.After(10 * time.Millisecond):
						continue
					}
				}
				m.pktCount.Add(1)
				select {
				case pktCh <- pkt:
				default:
					m.droppedCount.Add(1)
				}
			}
		}()
	}

	// Single extractor & metrics goroutine (no lock contention inside Extractor).
	m.wg.Add(1)
	go func() {
		defer m.wg.Done()
		expireTick := time.NewTicker(1 * time.Second)
		defer expireTick.Stop()

		var lastPkts, lastEvicted uint64
		lastMetricsAt := m.now()

		for {
			select {
			case <-runCtx.Done():
				return
			case pkt := <-pktCh:
				if obs := m.processPacketSafe(ext, pkt); obs != nil {
					m.emitObservation(*obs)
				}
				for _, ans := range ext.TakeDNSAnswers() {
					m.emitDNSAnswer(ans)
				}
			case <-expireTick.C:
				now := m.now()
				for _, partial := range m.expireSafe(ext, now) {
					m.emitObservation(partial)
				}
				// Handshakes evicted from a full flow table are lost observations: surface
				// them through the same "descartados" counter as dropped packets.
				if ev := ext.EvictedFlows(); ev > lastEvicted {
					m.droppedCount.Add(ev - lastEvicted)
					lastEvicted = ev
				}
				// Update packet rate and CPU warning metrics.
				curPkts := m.pktCount.Load()
				dt := now.Sub(lastMetricsAt).Seconds()
				if dt > 0 {
					pps := float64(curPkts-lastPkts) / dt
					dropped := m.droppedCount.Load()
					warn := pps >= m.cfg.CPUWarningPktRate
					warnMsg := ""
					if warn {
						warnMsg = fmt.Sprintf("tráfico elevado en puertos vigilados (%.0f pkt/s); el consumo de CPU puede superar el %.0f %%", pps, DefaultCPUWarningPercent)
					}
					m.updateMetrics(pps, dropped, warn, warnMsg)
					lastPkts = curPkts
					lastMetricsAt = now
				}
			}
		}
	}()

	return st
}

// Stop closes all open capture sources and waits for reader goroutines to exit.
func (m *Manager) Stop() model.CaptureStatus {
	m.lifeMu.Lock()
	defer m.lifeMu.Unlock()

	m.mu.Lock()
	cancel := m.cancel
	sources := m.sources
	m.cancel = nil
	m.sources = nil
	m.mu.Unlock()

	if cancel != nil {
		cancel()
	}
	for _, s := range sources {
		_ = s.Close()
	}
	m.wg.Wait()

	st := model.CaptureStatus{
		State:        model.CaptureStateDesactivada,
		Instructions: PermissionInstructions(runtime.GOOS),
	}
	m.setStatus(st)
	return st
}

// errReaderPanic is returned by readPacketSafe when a source's ReadPacket panicked.
var errReaderPanic = errors.New("captura: pánico recuperado al leer paquete")

// readPacketSafe isolates the OS source reader: a panic while decoding a capture buffer is
// converted into a transient error instead of crashing the whole application.
func (m *Manager) readPacketSafe(s Source) (pkt RawPacket, err error) {
	defer func() {
		if r := recover(); r != nil {
			m.panicCount.Add(1)
			pkt, err = RawPacket{}, errReaderPanic
		}
	}()
	return s.ReadPacket()
}

// processPacketSafe runs the extractor on one packet, dropping (and counting) a packet that
// triggers a panic so a single malformed frame from the network cannot take down the app.
func (m *Manager) processPacketSafe(ext *Extractor, pkt RawPacket) (obs *CapturedObservation) {
	defer func() {
		if r := recover(); r != nil {
			m.panicCount.Add(1)
			m.droppedCount.Add(1)
			obs = nil
		}
	}()
	return ext.ProcessPacket(pkt)
}

func (m *Manager) expireSafe(ext *Extractor, now time.Time) (out []CapturedObservation) {
	defer func() {
		if r := recover(); r != nil {
			m.panicCount.Add(1)
			out = nil
		}
	}()
	return ext.Expire(now)
}

// RecoveredPanics reports how many panics were contained while reading or parsing packets
// during the current capture session (expected to be zero; non-zero indicates a parser bug).
func (m *Manager) RecoveredPanics() uint64 {
	return m.panicCount.Load()
}

// DNSAnswers returns the channel of validated DNS answers (question name and the addresses it
// resolved to) observed while capture is active.
func (m *Manager) DNSAnswers() <-chan DNSAnswer {
	return m.dnsCh
}

func (m *Manager) emitDNSAnswer(ans DNSAnswer) {
	select {
	case m.dnsCh <- ans:
	default:
		m.droppedCount.Add(1)
	}
}

func (m *Manager) emitObservation(obs CapturedObservation) {
	select {
	case m.obsCh <- obs:
	default:
		m.droppedCount.Add(1)
	}
}

func (m *Manager) setStatus(st model.CaptureStatus) {
	m.mu.Lock()
	m.status = st
	cb := m.onStatusFunc
	m.mu.Unlock()
	if cb != nil {
		cb(st)
	}
}

func (m *Manager) updateMetrics(pps float64, dropped uint64, warn bool, warnMsg string) {
	m.mu.Lock()
	if m.status.State != model.CaptureStateActiva {
		m.mu.Unlock()
		return
	}
	changed := m.status.CPUWarning != warn
	m.status.PacketsPerSec = pps
	m.status.Dropped = dropped
	m.status.CPUWarning = warn
	m.status.CPUWarningMsg = warnMsg
	st := m.status
	cb := m.onStatusFunc
	m.mu.Unlock()
	if changed && cb != nil {
		cb(st)
	}
}

// EligibleInterfaces returns active, non-loopback network interfaces with at least one IP
// address (including VPN interfaces such as utun, tun, wg), plus the set of local IP addresses.
func EligibleInterfaces() ([]net.Interface, map[netip.Addr]struct{}) {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil, nil
	}
	var eligible []net.Interface
	localIPs := make(map[netip.Addr]struct{})

	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil || len(addrs) == 0 {
			continue
		}
		hasUsableIP := false
		for _, a := range addrs {
			var ip net.IP
			switch v := a.(type) {
			case *net.IPNet:
				ip = v.IP
			case *net.IPAddr:
				ip = v.IP
			}
			if ip == nil {
				continue
			}
			addr, ok := netip.AddrFromSlice(ip)
			if !ok {
				continue
			}
			addr = addr.Unmap()
			if addr.IsLoopback() || addr.IsUnspecified() || addr.IsMulticast() {
				continue
			}
			localIPs[addr] = struct{}{}
			if !addr.IsLinkLocalUnicast() {
				hasUsableIP = true
			}
		}
		if hasUsableIP {
			eligible = append(eligible, iface)
		}
	}
	return eligible, localIPs
}

// PermissionInstructions returns OS-specific, copyable instructions for granting unprivileged
// handshake capture permission without pqc-monitor ever requesting elevation.
func PermissionInstructions(goos string) string {
	switch goos {
	case "darwin":
		return "En macOS, concede acceso de lectura a /dev/bpf* añadiendo tu usuario al grupo access_bpf (por ejemplo con ChmodBPF de Wireshark o 'sudo dseditgroup -o edit -a $USER -t user access_bpf') y reinicia la sesión."
	case "linux":
		return "En Linux, concede la capacidad cap_net_raw al binario: sudo setcap cap_net_raw+ep $(which pqc-monitor)"
	case "windows":
		return "En Windows, instala Npcap (https://npcap.com) dejando desmarcada la opción 'Restrict Npcap driver's access to Administrators only'."
	default:
		return "La captura pasiva no está soportada en este sistema operativo."
	}
}
