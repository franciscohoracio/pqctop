package main

import (
	"context"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/wailsapp/wails/v2"
	"github.com/wailsapp/wails/v2/pkg/options"
	"github.com/wailsapp/wails/v2/pkg/options/assetserver"
	"github.com/wailsapp/wails/v2/pkg/options/mac"
	"github.com/wailsapp/wails/v2/pkg/options/windows"
	wailsruntime "github.com/wailsapp/wails/v2/pkg/runtime"

	"pqc-monitor/internal/capture"
	"pqc-monitor/internal/clientcap"
	"pqc-monitor/internal/model"
	"pqc-monitor/internal/names"
	"pqc-monitor/internal/probe"
	"pqc-monitor/internal/server"
	"pqc-monitor/internal/sockets"
	"pqc-monitor/internal/store"
	"pqc-monitor/web"
)

// Package-level hooks for Wails runtime functions to enable deterministic unit testing.
var (
	wailsEventsEmit     = wailsruntime.EventsEmit
	wailsSaveFileDialog = wailsruntime.SaveFileDialog
	wailsRun            = wails.Run
)

// DesktopApp exposes Go methods and live snapshot events to the native Wails v2 webview.
type DesktopApp struct {
	ctx            context.Context
	bgCtx          context.Context
	cancel         context.CancelFunc
	captureOnStart bool

	st    *store.Store
	coord *coordinator
	sched *probe.Scheduler
}

func newDesktopApp(cfg cliConfig) *DesktopApp {
	st := store.New()
	quicPorts := cfg.QUICPorts
	if len(quicPorts) == 0 {
		quicPorts = sockets.DefaultQUICPorts
	}
	poller := sockets.NewPoller(
		sockets.WithInterval(cfg.Interval),
		sockets.WithQUICPorts(quicPorts),
	)
	resolver := names.NewResolver(names.WithLookupTimeout(1500 * time.Millisecond))
	sched := probe.NewScheduler(probe.SchedulerConfig{
		QUICPorts:  quicPorts,
		NoPrivate:  cfg.NoPrivate,
		NoSSH:      cfg.NoSSH,
		Exclusions: cfg.Exclusions,
	})
	detector := clientcap.NewDetector(clientcap.WithKB(cfg.KB))
	capMgr := capture.NewManager(capture.ManagerConfig{
		QUICPorts: quicPorts,
	})
	coord := newCoordinator(poller, resolver, sched, detector, st).withCapture(capMgr)

	app := &DesktopApp{
		captureOnStart: cfg.Capture,
		st:             st,
		coord:          coord,
		sched:          sched,
	}
	capMgr.OnStatus(func(capSt model.CaptureStatus) {
		st.SetCaptureStatus(capSt)
		if app.ctx != nil {
			wailsEventsEmit(app.ctx, "capture-status", capSt)
		}
	})
	return app
}

func (a *DesktopApp) startup(ctx context.Context) {
	a.ctx = ctx
	a.bgCtx, a.cancel = context.WithCancel(ctx)

	if a.captureOnStart {
		capSt := a.coord.SetCapture(a.bgCtx, true)
		wailsEventsEmit(a.ctx, "capture-status", capSt)
	}

	go a.coord.runBackground(a.bgCtx)

	go func() {
		ch, unsub := a.st.Subscribe()
		defer unsub()
		for {
			select {
			case <-a.bgCtx.Done():
				return
			case snap, open := <-ch:
				if !open {
					return
				}
				wailsEventsEmit(a.ctx, "snapshot", snap)
			}
		}
	}()
}

func (a *DesktopApp) shutdown(_ context.Context) {
	if a.coord != nil {
		a.coord.stopCaptureLoop()
	}
	if a.cancel != nil {
		a.cancel()
	}
	if a.st != nil {
		a.st.Close()
	}
}

// GetSnapshot returns the current session snapshot for the desktop UI.
func (a *DesktopApp) GetSnapshot() model.Snapshot {
	return a.st.Snapshot()
}

// SetCapture enables or disables optional passive handshake capture for the current session.
func (a *DesktopApp) SetCapture(enabled bool) (model.CaptureStatus, error) {
	ctx := a.bgCtx
	if ctx == nil {
		ctx = context.Background()
	}
	st := a.coord.SetCapture(ctx, enabled)
	if a.ctx != nil {
		wailsEventsEmit(a.ctx, "capture-status", st)
	}
	return st, nil
}

// CheckCaptureReadiness runs a read-only preflight check of OS passive capture requirements.
func (a *DesktopApp) CheckCaptureReadiness() model.CapturePreflight {
	if a.coord == nil {
		return capture.CheckPreflight()
	}
	return a.coord.CheckCaptureReadiness()
}

// ProbeHost performs an on-demand manual TLS or SSH probe ignoring the cache.
func (a *DesktopApp) ProbeHost(target string) (model.ProbeResult, error) {
	return a.ProbeHostWithTransport(target, model.TransportTCP)
}

// ProbeHostWithTransport performs an on-demand manual TLS, SSH, or QUIC probe ignoring the cache.
func (a *DesktopApp) ProbeHostWithTransport(target string, transport string) (model.ProbeResult, error) {
	host, port, err := probe.ParseHostPort(target)
	if err != nil {
		return model.ProbeResult{}, err
	}
	ctx := a.bgCtx
	if ctx == nil {
		ctx = context.Background()
	}
	return a.sched.ProbeManualWithTransport(ctx, host, port, transport), nil
}

// ProbeDestination probes a session destination with the indicated DNS name and applies the
// classified result and name to that destination.
func (a *DesktopApp) ProbeDestination(ip string, port uint16, transport, hostname string) (model.AppliedProbeResult, error) {
	if a.coord == nil {
		return model.AppliedProbeResult{}, fmt.Errorf("coordinador no configurado")
	}
	ctx := a.bgCtx
	if ctx == nil {
		ctx = context.Background()
	}
	res, applied, reason, err := a.coord.ProbeDestination(ctx, ip, port, transport, hostname)
	if err != nil {
		return model.AppliedProbeResult{}, err
	}
	return model.AppliedProbeResult{
		ProbeResult: res,
		Applied:     applied,
		ApplyReason: reason,
	}, nil
}

// SaveExport opens a native "Save As..." dialog and writes the requested export format (json, csv, md, cbom, cbom-anon).
// Returns the chosen file path, or "" if the user cancelled the dialog.
func (a *DesktopApp) SaveExport(format string) (string, error) {
	f := strings.ToLower(strings.TrimSpace(format))
	snap := a.st.Snapshot()

	var (
		data            []byte
		err             error
		defaultFilename string
		filterName      string
		filterPattern   string
	)

	switch f {
	case "json":
		data, err = server.ExportJSON(snap)
		defaultFilename = "pqc-monitor-report.json"
		filterName = "JSON (*.json)"
		filterPattern = "*.json"
	case "csv":
		data, err = server.ExportCSV(snap)
		defaultFilename = "pqc-monitor-connections.csv"
		filterName = "CSV (*.csv)"
		filterPattern = "*.csv"
	case "md", "markdown":
		data = server.ExportMarkdown(snap)
		defaultFilename = "pqc-monitor-report.md"
		filterName = "Markdown (*.md)"
		filterPattern = "*.md"
	case "cbom", "cdx", "cyclonedx":
		data, err = server.ExportCBOMWithOptions(snap, server.CBOMOptions{ToolVersion: version})
		defaultFilename = "pqc-monitor-cbom.cdx.json"
		filterName = "CycloneDX CBOM (*.cdx.json)"
		filterPattern = "*.cdx.json"
	case "cbom-anon":
		data, err = server.ExportCBOMWithOptions(snap, server.CBOMOptions{ToolVersion: version, Anonymize: true})
		defaultFilename = "pqc-monitor-cbom-anonimo.cdx.json"
		filterName = "CycloneDX CBOM (*.cdx.json)"
		filterPattern = "*.cdx.json"
	default:
		return "", fmt.Errorf("formato de exportación inválido: %q", format)
	}
	if err != nil {
		return "", err
	}

	targetPath, err := wailsSaveFileDialog(a.ctx, wailsruntime.SaveDialogOptions{
		Title:           "Exportar reporte de pqc-monitor",
		DefaultFilename: defaultFilename,
		Filters: []wailsruntime.FileFilter{
			{DisplayName: filterName, Pattern: filterPattern},
		},
	})
	if err != nil {
		return "", err
	}
	if strings.TrimSpace(targetPath) == "" {
		// User cancelled the dialog.
		return "", nil
	}

	if err := os.WriteFile(targetPath, data, 0o600); err != nil {
		return "", fmt.Errorf("guardando archivo %s: %w", targetPath, err)
	}
	return targetPath, nil
}

func runDesktopApp(cfg cliConfig) error {
	app := newDesktopApp(cfg)

	return wailsRun(&options.App{
		Title:     "pqc-monitor",
		Width:     1280,
		Height:    820,
		MinWidth:  880,
		MinHeight: 560,
		AssetServer: &assetserver.Options{
			Assets: web.StaticFS(),
		},
		OnStartup:  app.startup,
		OnShutdown: app.shutdown,
		Bind: []interface{}{
			app,
		},
		Mac: &mac.Options{
			TitleBar: mac.TitleBarDefault(),
			About: &mac.AboutInfo{
				Title:   "pqc-monitor",
				Message: fmt.Sprintf("Versión %s (%s)\nMonitor local de criptografía post-cuántica (Apache-2.0)", version, commit),
			},
		},
		Windows: &windows.Options{
			Theme: windows.SystemDefault,
		},
	})
}
