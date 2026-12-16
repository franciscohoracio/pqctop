package main

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/wailsapp/wails/v2/pkg/options"
	wailsruntime "github.com/wailsapp/wails/v2/pkg/runtime"

	"pqc-monitor/internal/capture"
	"pqc-monitor/internal/clientcap"
	"pqc-monitor/internal/model"
	"pqc-monitor/internal/names"
	"pqc-monitor/internal/probe"
	"pqc-monitor/internal/sockets"
	"pqc-monitor/internal/store"
)

func newTestDesktopApp(t *testing.T) *DesktopApp {
	t.Helper()
	st := store.New(store.WithDebounce(20 * time.Millisecond))
	poller := sockets.NewPoller(
		sockets.WithInterval(5*time.Second),
		sockets.WithConnLister(func(_ context.Context) ([]sockets.RawConnection, error) {
			return nil, nil
		}),
	)
	resolver := names.NewResolver(names.WithDNSCacheReader(func() map[string]string { return nil }))
	sched := probe.NewScheduler(probe.SchedulerConfig{
		TLSProbe: func(_ context.Context, host string, port uint16, sni string) model.ProbeResult {
			return model.ProbeResult{
				Host:        host,
				Port:        port,
				Protocol:    "tls",
				SNI:         sni,
				ServerState: model.ServerStatePQC,
				TLSVersion:  model.TLSVersion13,
				CurveID:     model.CurveX25519MLKEM768,
				CurveName:   "X25519MLKEM768",
			}
		},
		SSHProbe: func(_ context.Context, host string, port uint16) model.ProbeResult {
			return model.ProbeResult{
				Host:             host,
				Port:             port,
				Protocol:         "ssh",
				ServerState:      model.ServerStatePQC,
				SSHKEXAlgorithms: []string{"mlkem768x25519-sha256"},
			}
		},
		QUICProbe: func(_ context.Context, host string, port uint16, sni string) model.ProbeResult {
			return model.ProbeResult{
				Host:        host,
				Port:        port,
				Transport:   model.TransportQUIC,
				Protocol:    "tls",
				SNI:         sni,
				ServerState: model.ServerStatePQC,
				TLSVersion:  model.TLSVersion13,
				CurveID:     model.CurveX25519MLKEM768,
				CurveName:   "X25519MLKEM768",
			}
		},
	})
	detector := clientcap.NewDetector()
	capMgr := capture.NewManager(capture.ManagerConfig{
		SourceFactory: func(_ capture.ManagerConfig) ([]capture.Source, error) {
			return nil, &capture.UnavailableError{Reason: "test sin permiso", Instructions: "setcap"}
		},
	})
	coord := newCoordinator(poller, resolver, sched, detector, st).withCapture(capMgr)
	return &DesktopApp{
		st:    st,
		coord: coord,
		sched: sched,
	}
}

func TestNewDesktopAppAndGetSnapshot(t *testing.T) {
	kb, err := clientcap.LoadEmbeddedKB()
	if err != nil {
		t.Fatalf("LoadEmbeddedKB failed: %v", err)
	}
	app := newDesktopApp(cliConfig{
		Interval:  2 * time.Second,
		NoPrivate: true,
		NoSSH:     true,
		KB:        kb,
	})
	defer app.shutdown(context.Background())

	snap := app.GetSnapshot()
	if snap.GeneratedAt.IsZero() {
		t.Errorf("expected non-zero GeneratedAt")
	}
	if snap.Summary.TotalConnections != 0 {
		t.Errorf("expected 0 initial connections, got %d", snap.Summary.TotalConnections)
	}
}

func TestDesktopAppStartupEmitsEventsAndShutdown(t *testing.T) {
	origEmit := wailsEventsEmit
	defer func() { wailsEventsEmit = origEmit }()

	var mu sync.Mutex
	var emittedEvents []string
	emittedCh := make(chan struct{}, 1)
	wailsEventsEmit = func(_ context.Context, eventName string, _ ...interface{}) {
		mu.Lock()
		emittedEvents = append(emittedEvents, eventName)
		mu.Unlock()
		select {
		case emittedCh <- struct{}{}:
		default:
		}
	}

	app := newTestDesktopApp(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	app.startup(ctx)
	app.st.UpsertConnections([]model.Connection{
		{
			PID:        10,
			AppName:    "curl",
			Executable: "/usr/bin/curl",
			RemoteIP:   "1.1.1.1",
			RemotePort: 443,
			Active:     true,
			FirstSeen:  time.Now(),
			LastSeen:   time.Now(),
		},
	})

	select {
	case <-emittedCh:
	case <-time.After(2 * time.Second):
		t.Fatalf("timed out waiting for snapshot event emission")
	}

	mu.Lock()
	gotEvents := append([]string(nil), emittedEvents...)
	mu.Unlock()
	if len(gotEvents) == 0 || gotEvents[0] != "snapshot" {
		t.Errorf("expected 'snapshot' event, got %v", gotEvents)
	}

	// Shutdown is safe to call twice.
	app.shutdown(ctx)
	app.shutdown(ctx)
}

func TestDesktopAppProbeHost(t *testing.T) {
	app := newTestDesktopApp(t)
	defer app.shutdown(context.Background())

	// Invalid target returns error.
	if _, err := app.ProbeHost(""); err == nil {
		t.Errorf("expected error for empty target")
	}
	if _, err := app.ProbeHost("example.com:99999"); err == nil {
		t.Errorf("expected error for invalid port")
	}

	// Valid TLS target works even before startup (nil bgCtx fallback).
	res, err := app.ProbeHost("cloudflare.com")
	if err != nil {
		t.Fatalf("ProbeHost TLS failed: %v", err)
	}
	if res.Protocol != "tls" || res.Port != 443 || res.ServerState != model.ServerStatePQC {
		t.Errorf("unexpected TLS ProbeResult: %+v", res)
	}

	// Valid SSH target.
	res, err = app.ProbeHost("git.example.test:22")
	if err != nil {
		t.Fatalf("ProbeHost SSH failed: %v", err)
	}
	if res.Protocol != "ssh" || res.Port != 22 || res.ServerState != model.ServerStatePQC {
		t.Errorf("unexpected SSH ProbeResult: %+v", res)
	}

	// Valid QUIC target.
	res, err = app.ProbeHostWithTransport("cloudflare.com", model.TransportQUIC)
	if err != nil {
		t.Fatalf("ProbeHostWithTransport QUIC failed: %v", err)
	}
	if res.Transport != model.TransportQUIC || res.CurveName != "X25519MLKEM768" {
		t.Errorf("unexpected QUIC ProbeResult: %+v", res)
	}

	// SetCapture returns no-disponible from test factory and emits capture-status.
	stCap, err := app.SetCapture(true)
	if err != nil || stCap.State != model.CaptureStateNoDisponible {
		t.Errorf("SetCapture(true) = (%+v, %v), want no-disponible", stCap, err)
	}
	stOff, err := app.SetCapture(false)
	if err != nil || stOff.State != model.CaptureStateDesactivada {
		t.Errorf("SetCapture(false) = (%+v, %v), want desactivada", stOff, err)
	}
}

func TestDesktopAppCheckCaptureReadiness(t *testing.T) {
	makeApp := func(res model.CapturePreflight) *DesktopApp {
		st := store.New(store.WithDebounce(20 * time.Millisecond))
		capMgr := capture.NewManager(capture.ManagerConfig{
			PreflightFunc: func() model.CapturePreflight { return res },
		})
		coord := newCoordinator(nil, nil, nil, nil, st).withCapture(capMgr)
		return &DesktopApp{st: st, coord: coord}
	}

	appReady := makeApp(model.CapturePreflight{
		OS:      "darwin",
		Ready:   true,
		Summary: "Listo para capturar",
		Checks: []model.PreflightCheck{
			{ID: "bpf_open", Label: "BPF", Status: model.PreflightStatusOK, Detail: "ok"},
		},
	})
	defer appReady.shutdown(context.Background())

	gotReady := appReady.CheckCaptureReadiness()
	if !gotReady.Ready || gotReady.OS != "darwin" || len(gotReady.Checks) != 1 {
		t.Fatalf("CheckCaptureReadiness ready = %+v, want ready=true", gotReady)
	}

	appNotReady := makeApp(model.CapturePreflight{
		OS:      "linux",
		Ready:   false,
		Summary: "Falta CAP_NET_RAW",
		Checks: []model.PreflightCheck{
			{ID: "cap_net_raw", Label: "CAP_NET_RAW", Status: model.PreflightStatusFail, Detail: "ausente"},
		},
		Steps: []model.RemediationStep{
			{Title: "Aplicar setcap", Detail: "Ejecuta en terminal", Command: "sudo setcap cap_net_raw+ep /usr/bin/pqc-monitor"},
		},
	})
	defer appNotReady.shutdown(context.Background())

	gotNotReady := appNotReady.CheckCaptureReadiness()
	if gotNotReady.Ready || gotNotReady.OS != "linux" || len(gotNotReady.Steps) != 1 {
		t.Fatalf("CheckCaptureReadiness not ready = %+v, want ready=false with steps", gotNotReady)
	}
}

func TestDesktopAppSaveExport(t *testing.T) {
	origDialog := wailsSaveFileDialog
	defer func() { wailsSaveFileDialog = origDialog }()

	app := newTestDesktopApp(t)
	defer app.shutdown(context.Background())

	app.st.UpsertConnections([]model.Connection{
		{
			PID:        42,
			AppName:    "chrome",
			Executable: "/bin/chrome",
			RemoteIP:   "1.1.1.1",
			RemotePort: 443,
			Hostname:   "cloudflare.com",
			Active:     true,
			FirstSeen:  time.Now(),
			LastSeen:   time.Now(),
		},
	})

	// Invalid format rejected before opening dialog.
	dialogCalled := false
	wailsSaveFileDialog = func(_ context.Context, _ wailsruntime.SaveDialogOptions) (string, error) {
		dialogCalled = true
		return "", nil
	}
	if _, err := app.SaveExport("xml"); err == nil {
		t.Errorf("expected error for unsupported export format")
	}
	if dialogCalled {
		t.Errorf("dialog should not be invoked for invalid format")
	}

	// User cancels dialog -> returns "", nil.
	wailsSaveFileDialog = func(_ context.Context, _ wailsruntime.SaveDialogOptions) (string, error) {
		return "   ", nil
	}
	if path, err := app.SaveExport("json"); err != nil || path != "" {
		t.Errorf("expected empty path and nil error on cancel, got (%q, %v)", path, err)
	}

	// Dialog returns error.
	dialogErr := errors.New("dialog failed")
	wailsSaveFileDialog = func(_ context.Context, _ wailsruntime.SaveDialogOptions) (string, error) {
		return "", dialogErr
	}
	if _, err := app.SaveExport("csv"); !errors.Is(err, dialogErr) {
		t.Errorf("expected dialog error, got %v", err)
	}

	// Successful saves for json, csv, and markdown.
	tmpDir := t.TempDir()
	cases := []struct {
		format      string
		filename    string
		wantDefault string
		wantContain string
	}{
		{"json", "out.json", "pqc-monitor-report.json", `"connections"`},
		{"csv", "out.csv", "pqc-monitor-connections.csv", "app,pid,destino,protocolo"},
		{"markdown", "out.md", "pqc-monitor-report.md", "# Reporte pqc-monitor"},
		{"cbom", "out.cdx.json", "pqc-monitor-cbom.cdx.json", `"bomFormat": "CycloneDX"`},
		{"cbom-anon", "anon.cdx.json", "pqc-monitor-cbom-anonimo.cdx.json", `"name": "equipo-anonimo"`},
	}

	for _, tc := range cases {
		outPath := filepath.Join(tmpDir, tc.filename)
		var gotOpts wailsruntime.SaveDialogOptions
		wailsSaveFileDialog = func(_ context.Context, opts wailsruntime.SaveDialogOptions) (string, error) {
			gotOpts = opts
			return outPath, nil
		}

		savedPath, err := app.SaveExport(tc.format)
		if err != nil {
			t.Fatalf("SaveExport(%q) failed: %v", tc.format, err)
		}
		if savedPath != outPath {
			t.Errorf("SaveExport(%q) path = %q, want %q", tc.format, savedPath, outPath)
		}
		if gotOpts.DefaultFilename != tc.wantDefault {
			t.Errorf("DefaultFilename = %q, want %q", gotOpts.DefaultFilename, tc.wantDefault)
		}
		raw, err := os.ReadFile(outPath)
		if err != nil {
			t.Fatalf("reading saved file %s: %v", outPath, err)
		}
		if !strings.Contains(string(raw), tc.wantContain) {
			t.Errorf("saved %s missing %q: %s", tc.format, tc.wantContain, string(raw))
		}
		if tc.format == "json" {
			var snap model.Snapshot
			if err := json.Unmarshal(raw, &snap); err != nil {
				t.Errorf("exported JSON is invalid: %v", err)
			}
		}
	}

	// Write failure (path points to an existing directory).
	wailsSaveFileDialog = func(_ context.Context, _ wailsruntime.SaveDialogOptions) (string, error) {
		return tmpDir, nil
	}
	if _, err := app.SaveExport("md"); err == nil {
		t.Errorf("expected error when writing to directory path")
	}
}

func TestRunDesktopAppConfiguresWailsOptions(t *testing.T) {
	origRun := wailsRun
	defer func() { wailsRun = origRun }()

	var captured *options.App
	wailsRun = func(opts *options.App) error {
		captured = opts
		return nil
	}

	kb, err := clientcap.LoadEmbeddedKB()
	if err != nil {
		t.Fatalf("LoadEmbeddedKB failed: %v", err)
	}
	if err := runDesktopApp(cliConfig{Interval: 2 * time.Second, KB: kb}); err != nil {
		t.Fatalf("runDesktopApp failed: %v", err)
	}
	if captured == nil {
		t.Fatalf("expected wailsRun to receive options.App")
	}
	if captured.Title != "pqc-monitor" || captured.AssetServer == nil || captured.AssetServer.Assets == nil {
		t.Errorf("unexpected wails options: %+v", captured)
	}
	if len(captured.Bind) != 1 {
		t.Errorf("expected 1 bound object, got %d", len(captured.Bind))
	}
}
