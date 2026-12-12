package sockets

import (
	"context"
	"fmt"
	"net/netip"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"

	gnet "github.com/shirou/gopsutil/v4/net"
	"github.com/shirou/gopsutil/v4/process"

	"pqc-monitor/internal/model"
)

const (
	// DefaultInterval is the default socket polling interval.
	DefaultInterval = 2 * time.Second

	// NoAccessLabel is assigned when a process cannot be inspected without elevated privileges.
	NoAccessLabel = "sin acceso"
)

// DefaultQUICPorts is the default list of remote UDP ports treated as QUIC.
var DefaultQUICPorts = []uint16{443}

// RawConnection is the minimal OS socket record needed by Poller.
type RawConnection struct {
	PID        int32
	Transport  string // "tcp" (default when empty) or "quic" (connected UDP)
	LocalIP    string
	LocalPort  uint16
	RemoteIP   string
	RemotePort uint16
	Status     string
}

// FlowKey uniquely identifies an active 5-tuple network flow for attribution.
type FlowKey struct {
	Transport  string
	LocalIP    string
	LocalPort  uint16
	RemoteIP   string
	RemotePort uint16
}

// FlowMatch is the process attribution resolved for a captured network flow.
type FlowMatch struct {
	PID        int32
	AppName    string
	Executable string
	NoAccess   bool
	Transport  string
	LocalIP    string
	LocalPort  uint16
	RemoteIP   string
	RemotePort uint16
}

// ProcessInfo holds the attributes read from an OS process.
type ProcessInfo struct {
	Name       string
	Executable string
	NoAccess   bool
}

// ConnLister reads active TCP and UDP connections from the operating system.
type ConnLister func(ctx context.Context) ([]RawConnection, error)

// ProcInspector resolves a PID to its process name and executable path.
type ProcInspector func(ctx context.Context, pid int32) ProcessInfo

// Poller periodically enumerates active TCP and QUIC (connected UDP) connections,
// maintains session history, and indexes live sockets for flow attribution.
type Poller struct {
	interval       time.Duration
	list           ConnLister
	inspect        ProcInspector
	now            func() time.Time
	quicPorts      map[uint16]struct{}
	windowsUDPMode bool

	mu            sync.Mutex
	history       map[connKey]*model.Connection
	liveFlows     map[FlowKey]FlowMatch
	udpLocalIndex map[uint16]FlowMatch

	rateMu        sync.Mutex
	lastExtraPoll time.Time
}

type connKey struct {
	app        string
	remoteIP   string
	remotePort uint16
	transport  string
}

// Option customizes a Poller.
type Option func(*Poller)

// WithInterval sets the polling interval. Non-positive values keep DefaultInterval.
func WithInterval(d time.Duration) Option {
	return func(p *Poller) {
		if d > 0 {
			p.interval = d
		}
	}
}

// WithQUICPorts configures which remote UDP ports are discovered as QUIC connections.
func WithQUICPorts(ports []uint16) Option {
	return func(p *Poller) {
		p.quicPorts = make(map[uint16]struct{}, len(ports))
		for _, port := range ports {
			if port > 0 {
				p.quicPorts[port] = struct{}{}
			}
		}
	}
}

// WithWindowsUDPMode overrides whether UDP sockets are indexed only by local port
// without creating connections (default: runtime.GOOS == "windows").
func WithWindowsUDPMode(enabled bool) Option {
	return func(p *Poller) {
		p.windowsUDPMode = enabled
	}
}

// WithConnLister overrides the OS connection enumerator (primarily for tests).
func WithConnLister(fn ConnLister) Option {
	return func(p *Poller) {
		if fn != nil {
			p.list = fn
		}
	}
}

// WithProcInspector overrides the OS process inspector (primarily for tests).
func WithProcInspector(fn ProcInspector) Option {
	return func(p *Poller) {
		if fn != nil {
			p.inspect = fn
		}
	}
}

// WithClock overrides the clock used for timestamps and immediate-poll rate limiting.
func WithClock(fn func() time.Time) Option {
	return func(p *Poller) {
		if fn != nil {
			p.now = fn
		}
	}
}

// NewPoller creates a Poller using gopsutil v4 by default.
func NewPoller(opts ...Option) *Poller {
	quicPorts := make(map[uint16]struct{}, len(DefaultQUICPorts))
	for _, port := range DefaultQUICPorts {
		quicPorts[port] = struct{}{}
	}
	p := &Poller{
		interval:       DefaultInterval,
		list:           defaultConnLister,
		inspect:        defaultProcInspector,
		now:            time.Now,
		quicPorts:      quicPorts,
		windowsUDPMode: runtime.GOOS == "windows",
		history:        make(map[connKey]*model.Connection),
		liveFlows:      make(map[FlowKey]FlowMatch),
		udpLocalIndex:  make(map[uint16]FlowMatch),
	}
	for _, opt := range opts {
		opt(p)
	}
	return p
}

// Interval returns the configured polling interval.
func (p *Poller) Interval() time.Duration {
	return p.interval
}

// IsIgnoredRemoteAddr reports whether an IP should be excluded from discovery
// (invalid, unspecified, loopback, link-local, or multicast).
func IsIgnoredRemoteAddr(rawIP string) (normalized string, ignored bool) {
	addr, err := netip.ParseAddr(strings.TrimSpace(rawIP))
	if err != nil {
		return "", true
	}
	addr = addr.Unmap()
	if addr.IsUnspecified() || addr.IsLoopback() || addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() || addr.IsMulticast() {
		return addr.String(), true
	}
	return addr.String(), false
}

func normalizeLocalAddr(rawIP string) string {
	addr, err := netip.ParseAddr(strings.TrimSpace(rawIP))
	if err != nil {
		return ""
	}
	addr = addr.Unmap()
	if addr.IsUnspecified() {
		return ""
	}
	return addr.String()
}

func normalizeTransport(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "quic", "udp":
		return model.TransportQUIC
	default:
		return model.TransportTCP
	}
}

// PollOnce reads active TCP and UDP/QUIC connections, updates session history and live flow
// attribution indexes, and returns a snapshot.
func (p *Poller) PollOnce(ctx context.Context) ([]model.Connection, error) {
	rawConns, err := p.list(ctx)
	if err != nil {
		return nil, err
	}

	ts := p.now()
	procCache := make(map[int32]ProcessInfo)
	seen := make(map[connKey]struct{})
	nextLive := make(map[FlowKey]FlowMatch)
	nextUDPLocal := make(map[uint16]FlowMatch)

	inspectPID := func(pid int32) ProcessInfo {
		if info, ok := procCache[pid]; ok {
			return info
		}
		info := p.inspect(ctx, pid)
		if strings.TrimSpace(info.Name) == "" {
			info.Name = NoAccessLabel
			info.NoAccess = true
		}
		procCache[pid] = info
		return info
	}

	p.mu.Lock()
	defer p.mu.Unlock()

	for _, rc := range rawConns {
		transport := normalizeTransport(rc.Transport)
		localIP := normalizeLocalAddr(rc.LocalIP)

		if transport == model.TransportQUIC {
			// On Windows, UDP sockets do not expose a remote address: index by local port
			// and PID only, without adding connections to history.
			if p.windowsUDPMode {
				if rc.LocalPort != 0 {
					info := inspectPID(rc.PID)
					nextUDPLocal[rc.LocalPort] = FlowMatch{
						PID:        rc.PID,
						AppName:    info.Name,
						Executable: info.Executable,
						NoAccess:   info.NoAccess,
						Transport:  model.TransportQUIC,
						LocalIP:    localIP,
						LocalPort:  rc.LocalPort,
					}
				}
				continue
			}

			// On macOS/Linux, require a connected UDP socket with a non-ignored remote IP
			// and a remote port in the configured QUIC port list.
			if rc.RemotePort == 0 {
				continue
			}
			if _, ok := p.quicPorts[rc.RemotePort]; !ok {
				continue
			}
			ip, ignored := IsIgnoredRemoteAddr(rc.RemoteIP)
			if ignored {
				continue
			}

			info := inspectPID(rc.PID)
			match := FlowMatch{
				PID:        rc.PID,
				AppName:    info.Name,
				Executable: info.Executable,
				NoAccess:   info.NoAccess,
				Transport:  model.TransportQUIC,
				LocalIP:    localIP,
				LocalPort:  rc.LocalPort,
				RemoteIP:   ip,
				RemotePort: rc.RemotePort,
			}
			if rc.LocalPort != 0 {
				nextLive[FlowKey{
					Transport:  model.TransportQUIC,
					LocalIP:    localIP,
					LocalPort:  rc.LocalPort,
					RemoteIP:   ip,
					RemotePort: rc.RemotePort,
				}] = match
				nextUDPLocal[rc.LocalPort] = match
			}

			key := makeConnKey(info, rc.PID, ip, rc.RemotePort, model.TransportQUIC)
			seen[key] = struct{}{}
			p.upsertHistoryLocked(key, rc, info, ip, model.TransportQUIC, ts)
			continue
		}

		// TCP connection handling.
		if rc.RemotePort == 0 {
			continue
		}
		if rc.Status != "" && !strings.EqualFold(rc.Status, "ESTABLISHED") {
			continue
		}
		ip, ignored := IsIgnoredRemoteAddr(rc.RemoteIP)
		if ignored {
			continue
		}

		info := inspectPID(rc.PID)
		if rc.LocalPort != 0 {
			nextLive[FlowKey{
				Transport:  model.TransportTCP,
				LocalIP:    localIP,
				LocalPort:  rc.LocalPort,
				RemoteIP:   ip,
				RemotePort: rc.RemotePort,
			}] = FlowMatch{
				PID:        rc.PID,
				AppName:    info.Name,
				Executable: info.Executable,
				NoAccess:   info.NoAccess,
				Transport:  model.TransportTCP,
				LocalIP:    localIP,
				LocalPort:  rc.LocalPort,
				RemoteIP:   ip,
				RemotePort: rc.RemotePort,
			}
		}

		key := makeConnKey(info, rc.PID, ip, rc.RemotePort, model.TransportTCP)
		seen[key] = struct{}{}
		p.upsertHistoryLocked(key, rc, info, ip, model.TransportTCP, ts)
	}

	for key, conn := range p.history {
		if _, stillActive := seen[key]; !stillActive {
			conn.Active = false
		}
	}

	p.liveFlows = nextLive
	p.udpLocalIndex = nextUDPLocal

	return p.snapshotLocked(), nil
}

func (p *Poller) upsertHistoryLocked(key connKey, rc RawConnection, info ProcessInfo, ip, transport string, ts time.Time) {
	if existing, exists := p.history[key]; exists {
		existing.LastSeen = ts
		existing.Active = true
		existing.PID = rc.PID
		if rc.LocalPort != 0 {
			existing.LocalPort = rc.LocalPort
		}
		if existing.Executable == "" && info.Executable != "" {
			existing.Executable = info.Executable
		}
		return
	}
	p.history[key] = &model.Connection{
		PID:        rc.PID,
		AppName:    info.Name,
		Executable: info.Executable,
		NoAccess:   info.NoAccess,
		Transport:  transport,
		LocalPort:  rc.LocalPort,
		RemoteIP:   ip,
		RemotePort: rc.RemotePort,
		Active:     true,
		FirstSeen:  ts,
		LastSeen:   ts,
	}
}

// Lookup attributes a captured network flow to its process using the live socket index
// from the most recent poll. For QUIC flows (including Windows UDP), falls back to the
// local UDP port index when an exact 5-tuple entry is absent.
func (p *Poller) Lookup(flow FlowKey) (FlowMatch, bool) {
	transport := normalizeTransport(flow.Transport)
	localIP := normalizeLocalAddr(flow.LocalIP)
	remoteIP, ignored := IsIgnoredRemoteAddr(flow.RemoteIP)
	if ignored {
		return FlowMatch{}, false
	}

	p.mu.Lock()
	defer p.mu.Unlock()

	exact := FlowKey{
		Transport:  transport,
		LocalIP:    localIP,
		LocalPort:  flow.LocalPort,
		RemoteIP:   remoteIP,
		RemotePort: flow.RemotePort,
	}
	if m, ok := p.liveFlows[exact]; ok {
		return m, true
	}

	// Wildcard local IP fallback (e.g., socket bound to 0.0.0.0 / ::).
	if localIP != "" {
		wild := exact
		wild.LocalIP = ""
		if m, ok := p.liveFlows[wild]; ok {
			return m, true
		}
	}

	// Match by (transport, localPort, remoteIP, remotePort) across any local IP.
	if flow.LocalPort != 0 {
		for k, m := range p.liveFlows {
			if k.Transport == transport && k.LocalPort == flow.LocalPort &&
				k.RemoteIP == remoteIP && k.RemotePort == flow.RemotePort {
				return m, true
			}
		}
	}

	// QUIC fallback via local UDP port index (essential on Windows where UDP table omits remote IP).
	if transport == model.TransportQUIC && flow.LocalPort != 0 {
		if m, ok := p.udpLocalIndex[flow.LocalPort]; ok {
			m.RemoteIP = remoteIP
			m.RemotePort = flow.RemotePort
			m.LocalIP = localIP
			return m, true
		}
	}

	return FlowMatch{}, false
}

// RequestPoll executes an immediate out-of-band PollOnce, rate-limited to at most one
// extra poll per second. Returns polled=false when rate-limited.
func (p *Poller) RequestPoll(ctx context.Context) (polled bool, conns []model.Connection, err error) {
	p.rateMu.Lock()
	now := p.now()
	if !p.lastExtraPoll.IsZero() && now.Sub(p.lastExtraPoll) < time.Second {
		p.rateMu.Unlock()
		return false, nil, nil
	}
	p.lastExtraPoll = now
	p.rateMu.Unlock()

	conns, err = p.PollOnce(ctx)
	return true, conns, err
}

// Snapshot returns a copy of the current session connection history.
func (p *Poller) Snapshot() []model.Connection {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.snapshotLocked()
}

// Run polls immediately and then at the configured interval until ctx is canceled.
func (p *Poller) Run(ctx context.Context, onUpdate func([]model.Connection, error)) {
	conns, err := p.PollOnce(ctx)
	if onUpdate != nil {
		onUpdate(conns, err)
	}

	ticker := time.NewTicker(p.interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			conns, err := p.PollOnce(ctx)
			if onUpdate != nil {
				onUpdate(conns, err)
			}
		}
	}
}

func (p *Poller) snapshotLocked() []model.Connection {
	out := make([]model.Connection, 0, len(p.history))
	for _, c := range p.history {
		out = append(out, *c)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Active != out[j].Active {
			return out[i].Active
		}
		if !out[i].LastSeen.Equal(out[j].LastSeen) {
			return out[i].LastSeen.After(out[j].LastSeen)
		}
		if out[i].AppName != out[j].AppName {
			return out[i].AppName < out[j].AppName
		}
		if out[i].RemoteIP != out[j].RemoteIP {
			return out[i].RemoteIP < out[j].RemoteIP
		}
		if out[i].RemotePort != out[j].RemotePort {
			return out[i].RemotePort < out[j].RemotePort
		}
		return out[i].Transport < out[j].Transport
	})
	return out
}

func makeConnKey(info ProcessInfo, pid int32, ip string, port uint16, transport string) connKey {
	app := info.Executable
	if app == "" {
		if info.NoAccess {
			app = fmt.Sprintf("%s:%d", NoAccessLabel, pid)
		} else {
			app = info.Name
		}
	}
	return connKey{
		app:        app,
		remoteIP:   ip,
		remotePort: port,
		transport:  transport,
	}
}

func defaultConnLister(ctx context.Context) ([]RawConnection, error) {
	tcpStats, err := gnet.ConnectionsWithContext(ctx, "tcp")
	if err != nil {
		return nil, err
	}
	out := make([]RawConnection, 0, len(tcpStats))
	for _, st := range tcpStats {
		if st.Raddr.IP == "" || st.Raddr.Port == 0 || st.Raddr.Port > 65535 {
			continue
		}
		var localPort uint16
		if st.Laddr.Port <= 65535 {
			localPort = uint16(st.Laddr.Port)
		}
		out = append(out, RawConnection{
			PID:        st.Pid,
			Transport:  model.TransportTCP,
			LocalIP:    st.Laddr.IP,
			LocalPort:  localPort,
			RemoteIP:   st.Raddr.IP,
			RemotePort: uint16(st.Raddr.Port),
			Status:     st.Status,
		})
	}

	udpStats, udpErr := gnet.ConnectionsWithContext(ctx, "udp")
	if udpErr == nil {
		for _, st := range udpStats {
			var localPort uint16
			if st.Laddr.Port <= 65535 {
				localPort = uint16(st.Laddr.Port)
			}
			var remotePort uint16
			if st.Raddr.Port <= 65535 {
				remotePort = uint16(st.Raddr.Port)
			}
			out = append(out, RawConnection{
				PID:        st.Pid,
				Transport:  model.TransportQUIC,
				LocalIP:    st.Laddr.IP,
				LocalPort:  localPort,
				RemoteIP:   st.Raddr.IP,
				RemotePort: remotePort,
				Status:     st.Status,
			})
		}
	}

	return out, nil
}

func defaultProcInspector(ctx context.Context, pid int32) ProcessInfo {
	if pid <= 0 {
		return ProcessInfo{Name: NoAccessLabel, NoAccess: true}
	}
	proc, err := process.NewProcessWithContext(ctx, pid)
	if err != nil {
		return ProcessInfo{Name: NoAccessLabel, NoAccess: true}
	}
	name, err := proc.NameWithContext(ctx)
	if err != nil || strings.TrimSpace(name) == "" {
		return ProcessInfo{Name: NoAccessLabel, NoAccess: true}
	}
	exe, _ := proc.ExeWithContext(ctx)
	return ProcessInfo{
		Name:       name,
		Executable: exe,
		NoAccess:   false,
	}
}
