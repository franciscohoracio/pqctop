package sockets

import (
	"context"
	"fmt"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"time"

	gnet "github.com/shirou/gopsutil/v4/net"
	"github.com/shirou/gopsutil/v4/process"

	"pqc-monitor/internal/model"
)

const (
	// DefaultInterval is the default TCP polling interval.
	DefaultInterval = 2 * time.Second

	// NoAccessLabel is assigned when a process cannot be inspected without elevated privileges.
	NoAccessLabel = "sin acceso"
)

// RawConnection is the minimal OS socket record needed by Poller.
type RawConnection struct {
	PID        int32
	RemoteIP   string
	RemotePort uint16
	Status     string
}

// ProcessInfo holds the attributes read from an OS process.
type ProcessInfo struct {
	Name       string
	Executable string
	NoAccess   bool
}

// ConnLister reads active TCP connections from the operating system.
type ConnLister func(ctx context.Context) ([]RawConnection, error)

// ProcInspector resolves a PID to its process name and executable path.
type ProcInspector func(ctx context.Context, pid int32) ProcessInfo

// Poller periodically enumerates active TCP connections and maintains session history.
type Poller struct {
	interval time.Duration
	list     ConnLister
	inspect  ProcInspector
	now      func() time.Time

	mu      sync.Mutex
	history map[connKey]*model.Connection
}

type connKey struct {
	app        string
	remoteIP   string
	remotePort uint16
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

// WithConnLister overrides the OS TCP connection enumerator (primarily for tests).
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

// WithClock overrides the clock used for FirstSeen and LastSeen timestamps.
func WithClock(fn func() time.Time) Option {
	return func(p *Poller) {
		if fn != nil {
			p.now = fn
		}
	}
}

// NewPoller creates a Poller using gopsutil v4 by default.
func NewPoller(opts ...Option) *Poller {
	p := &Poller{
		interval: DefaultInterval,
		list:     defaultConnLister,
		inspect:  defaultProcInspector,
		now:      time.Now,
		history:  make(map[connKey]*model.Connection),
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

// PollOnce reads active TCP connections, updates session history, and returns a snapshot.
func (p *Poller) PollOnce(ctx context.Context) ([]model.Connection, error) {
	rawConns, err := p.list(ctx)
	if err != nil {
		return nil, err
	}

	ts := p.now()
	procCache := make(map[int32]ProcessInfo)
	seen := make(map[connKey]struct{})

	p.mu.Lock()
	defer p.mu.Unlock()

	for _, rc := range rawConns {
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

		info, ok := procCache[rc.PID]
		if !ok {
			info = p.inspect(ctx, rc.PID)
			if strings.TrimSpace(info.Name) == "" {
				info.Name = NoAccessLabel
				info.NoAccess = true
			}
			procCache[rc.PID] = info
		}

		key := makeConnKey(info, rc.PID, ip, rc.RemotePort)
		seen[key] = struct{}{}

		if existing, exists := p.history[key]; exists {
			existing.LastSeen = ts
			existing.Active = true
			existing.PID = rc.PID
			if existing.Executable == "" && info.Executable != "" {
				existing.Executable = info.Executable
			}
		} else {
			p.history[key] = &model.Connection{
				PID:        rc.PID,
				AppName:    info.Name,
				Executable: info.Executable,
				NoAccess:   info.NoAccess,
				RemoteIP:   ip,
				RemotePort: rc.RemotePort,
				Active:     true,
				FirstSeen:  ts,
				LastSeen:   ts,
			}
		}
	}

	for key, conn := range p.history {
		if _, stillActive := seen[key]; !stillActive {
			conn.Active = false
		}
	}

	return p.snapshotLocked(), nil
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
		return out[i].RemotePort < out[j].RemotePort
	})
	return out
}

func makeConnKey(info ProcessInfo, pid int32, ip string, port uint16) connKey {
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
	}
}

func defaultConnLister(ctx context.Context) ([]RawConnection, error) {
	stats, err := gnet.ConnectionsWithContext(ctx, "tcp")
	if err != nil {
		return nil, err
	}
	out := make([]RawConnection, 0, len(stats))
	for _, st := range stats {
		if st.Raddr.IP == "" || st.Raddr.Port == 0 || st.Raddr.Port > 65535 {
			continue
		}
		out = append(out, RawConnection{
			PID:        st.Pid,
			RemoteIP:   st.Raddr.IP,
			RemotePort: uint16(st.Raddr.Port),
			Status:     st.Status,
		})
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
