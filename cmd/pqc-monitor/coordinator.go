package main

import (
	"context"
	"sync"
	"time"

	"pqc-monitor/internal/clientcap"
	"pqc-monitor/internal/model"
	"pqc-monitor/internal/names"
	"pqc-monitor/internal/probe"
	"pqc-monitor/internal/sockets"
	"pqc-monitor/internal/store"
)

type destKey struct {
	ip   string
	port uint16
}

type appProtoKey struct {
	exe   string
	app   string
	proto string
}

// coordinator wires sockets.Poller, names.Resolver, probe.Scheduler, and clientcap.Detector into store.Store.
type coordinator struct {
	poller   *sockets.Poller
	resolver *names.Resolver
	sched    *probe.Scheduler
	detector *clientcap.Detector
	st       *store.Store

	mu          sync.Mutex
	inFlightDst map[destKey]struct{}
}

func newCoordinator(
	poller *sockets.Poller,
	resolver *names.Resolver,
	sched *probe.Scheduler,
	detector *clientcap.Detector,
	st *store.Store,
) *coordinator {
	return &coordinator{
		poller:      poller,
		resolver:    resolver,
		sched:       sched,
		detector:    detector,
		st:          st,
		inFlightDst: make(map[destKey]struct{}),
	}
}

// pollAndEnrichOnce executes one poll and enriches all connections concurrently.
// It waits until all enrichment finishes or ctx expires.
func (c *coordinator) pollAndEnrichOnce(ctx context.Context) error {
	conns, err := c.poller.PollOnce(ctx)
	if err != nil {
		return err
	}
	c.st.UpsertConnections(conns)
	c.resolver.RefreshDNSCache()

	// 1. Resolve unique IPs concurrently (capped at 16) before probing so SNI is populated when available.
	uniqueIPs := make(map[string]struct{})
	for _, conn := range conns {
		uniqueIPs[conn.RemoteIP] = struct{}{}
	}
	resolvedByIP := make(map[string]string, len(uniqueIPs))
	var resMu sync.Mutex
	var nameWG sync.WaitGroup
	nameSem := make(chan struct{}, 16)
	for ip := range uniqueIPs {
		nameWG.Add(1)
		go func(targetIP string) {
			defer nameWG.Done()
			select {
			case nameSem <- struct{}{}:
				defer func() { <-nameSem }()
			case <-ctx.Done():
				return
			}
			rn := c.resolver.Resolve(ctx, targetIP)
			if rn.Hostname != "" {
				c.st.SetHostname(targetIP, rn)
				resMu.Lock()
				resolvedByIP[targetIP] = rn.Hostname
				resMu.Unlock()
			}
		}(ip)
	}
	nameWG.Wait()

	// 2. Probe unique destinations and detect client capabilities concurrently.
	uniqueDests := make(map[destKey]string)
	for _, conn := range conns {
		dk := destKey{ip: conn.RemoteIP, port: conn.RemotePort}
		if _, exists := uniqueDests[dk]; !exists {
			uniqueDests[dk] = resolvedByIP[conn.RemoteIP]
		}
	}

	uniqueApps := make(map[appProtoKey]struct{})
	for _, conn := range conns {
		proto := protocolForPort(conn.RemotePort)
		uniqueApps[appProtoKey{exe: conn.Executable, app: conn.AppName, proto: proto}] = struct{}{}
	}

	var wg sync.WaitGroup

	// Client capability detection.
	for ak := range uniqueApps {
		wg.Add(1)
		go func(k appProtoKey) {
			defer wg.Done()
			cap := c.detector.Detect(ctx, k.proto, k.app, k.exe)
			c.st.SetClientCapability(k.exe, k.app, k.proto, cap)
		}(ak)
	}

	// Destination probing.
	for dk, hostname := range uniqueDests {
		wg.Add(1)
		go func(target destKey, host string) {
			defer wg.Done()
			if !c.markInFlight(target) {
				return
			}
			defer c.clearInFlight(target)

			res := c.sched.Probe(ctx, target.ip, target.port, host)
			c.st.SetProbeResult(target.ip, target.port, res)
		}(dk, hostname)
	}

	done := make(chan struct{})
	go func() {
		wg.Wait()
		close(done)
	}()

	select {
	case <-done:
	case <-ctx.Done():
	}
	return nil
}

// runBackground polls continuously at the configured interval, enriching destinations asynchronously.
func (c *coordinator) runBackground(ctx context.Context) {
	pollTick := func() {
		enrichCtx, cancel := context.WithTimeout(ctx, probe.DefaultTimeout+2*time.Second)
		go func() {
			defer cancel()
			_ = c.pollAndEnrichOnce(enrichCtx)
		}()
	}

	pollTick()
	ticker := time.NewTicker(c.poller.Interval())
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			pollTick()
		}
	}
}

func (c *coordinator) markInFlight(dk destKey) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if _, exists := c.inFlightDst[dk]; exists {
		return false
	}
	c.inFlightDst[dk] = struct{}{}
	return true
}

func (c *coordinator) clearInFlight(dk destKey) {
	c.mu.Lock()
	defer c.mu.Unlock()
	delete(c.inFlightDst, dk)
}

func protocolForPort(port uint16) string {
	for _, p := range probe.DefaultSSHPorts {
		if port == p {
			return "ssh"
		}
	}
	return "tls"
}

// unused helper check: ensures model is referenced if needed.
var _ = model.VerdictIndeterminado
