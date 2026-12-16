package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/signal"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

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

const exitCodeFailOn = 3

// Build metadata injected via -ldflags at release time (design D12).
var (
	version = "dev"
	commit  = "none"
	date    = "unknown"

	openBrowserFn   = openBrowser
	runDesktopAppFn = runDesktopApp

	newSnapshotCoordinatorFn = defaultSnapshotCoordinator
	newProbeSchedulerFn      = defaultProbeScheduler
)

type cliConfig struct {
	WebMode      bool
	Port         int
	NoBrowser    bool
	Interval     time.Duration
	NoPrivate    bool
	NoSSH        bool
	ExcludeRaw   string
	AppsDBPath   string
	JSONMode     bool
	CBOMMode     bool
	Anonymize    bool
	Capture      bool
	QUICPortsRaw string
	FailOnRaw    string
	Duration     time.Duration
	ShowVer      bool

	QUICPorts  []uint16
	FailOn     map[model.Verdict]struct{}
	Exclusions *probe.Exclusions
	KB         *clientcap.KnowledgeBase
}

func main() {
	os.Exit(run(filterMacFinderArgs(os.Args[1:]), os.Stdout, os.Stderr))
}

// filterMacFinderArgs strips macOS LaunchServices -psn_* arguments passed when opening a .app bundle.
func filterMacFinderArgs(args []string) []string {
	out := make([]string, 0, len(args))
	for _, a := range args {
		if strings.HasPrefix(a, "-psn_") {
			continue
		}
		out = append(out, a)
	}
	return out
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) > 0 && args[0] == "probe" {
		return runProbeCmd(args[1:], stdout, stderr)
	}

	cfg, err := parseFlags(args, stderr)
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 2
	}

	if cfg.ShowVer {
		fmt.Fprintf(stdout, "pqc-monitor %s (commit: %s, go: %s)\n", version, commit, runtime.Version())
		return 0
	}

	if cfg.JSONMode || cfg.CBOMMode {
		return runSnapshotCmd(cfg, stdout, stderr)
	}

	if cfg.WebMode {
		if err := runLocalServer(cfg, stdout, stderr); err != nil {
			fmt.Fprintf(stderr, "error: %v\n", err)
			return 1
		}
		return 0
	}

	if err := runDesktopAppFn(cfg); err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	return 0
}

func parseFlags(args []string, stderr io.Writer) (cliConfig, error) {
	var cfg cliConfig
	fs := flag.NewFlagSet("pqc-monitor", flag.ContinueOnError)
	fs.SetOutput(stderr)

	fs.BoolVar(&cfg.WebMode, "web", false, "levantar el servidor HTTP local en 127.0.0.1 en lugar de la ventana nativa")
	fs.IntVar(&cfg.Port, "port", 0, "puerto TCP local en 127.0.0.1 para modo --web (0 = aleatorio)")
	fs.BoolVar(&cfg.NoBrowser, "no-browser", false, "no abrir automáticamente el navegador en modo --web")
	fs.DurationVar(&cfg.Interval, "interval", sockets.DefaultInterval, "intervalo de lectura de conexiones (p. ej. 2s, 5s)")
	fs.BoolVar(&cfg.NoPrivate, "no-private", false, "excluir del sondeo redes privadas (RFC1918/ULA)")
	fs.BoolVar(&cfg.NoSSH, "no-ssh", false, "desactivar el sondeo de destinos SSH")
	fs.StringVar(&cfg.ExcludeRaw, "exclude", "", "lista de hosts o CIDR separados por comas a excluir del sondeo")
	fs.StringVar(&cfg.AppsDBPath, "apps-db", "", "ruta a un archivo apps.json adicional con prioridad sobre el embebido")
	fs.BoolVar(&cfg.JSONMode, "json", false, "emitir snapshot en JSON por stdout y salir sin levantar la GUI")
	fs.BoolVar(&cfg.CBOMMode, "cbom", false, "emitir inventario criptográfico CBOM CycloneDX 1.6 por stdout y salir sin levantar la GUI")
	fs.BoolVar(&cfg.Anonymize, "anonymize", false, "con --cbom, sustituir el nombre del equipo y el directorio personal de las rutas para compartir el CBOM")
	fs.BoolVar(&cfg.Capture, "capture", false, "activar captura pasiva opcional de metadatos de handshake y DNS (en memoria, sin elevación)")
	fs.StringVar(&cfg.QUICPortsRaw, "quic-ports", "443", "lista separada por comas de puertos UDP a inspeccionar como QUIC")
	fs.StringVar(&cfg.FailOnRaw, "fail-on", "", "lista de veredictos separados por comas que provocan código de salida 3")
	fs.DurationVar(&cfg.Duration, "duration", 0, "duración de observación antes de emitir --json o --cbom (p. ej. 30s, 1m)")
	fs.BoolVar(&cfg.ShowVer, "version", false, "mostrar versión, commit y versión de Go y salir")

	if err := fs.Parse(args); err != nil {
		return cfg, err
	}
	if fs.NArg() > 0 {
		return cfg, fmt.Errorf("argumento inesperado %q (usa 'pqc-monitor probe HOST[:PORT]' para sondear un host)", fs.Arg(0))
	}
	if cfg.ShowVer {
		return cfg, nil
	}

	if cfg.JSONMode && cfg.CBOMMode {
		return cfg, fmt.Errorf("los modos --json y --cbom son excluyentes")
	}
	if cfg.Anonymize && !cfg.CBOMMode {
		return cfg, fmt.Errorf("--anonymize solo aplica a --cbom")
	}
	if cfg.Port < 0 || cfg.Port > 65535 {
		return cfg, fmt.Errorf("puerto inválido %d (debe estar entre 0 y 65535)", cfg.Port)
	}
	if cfg.Interval <= 0 {
		return cfg, fmt.Errorf("intervalo inválido %v (debe ser mayor a 0)", cfg.Interval)
	}
	if cfg.Duration < 0 {
		return cfg, fmt.Errorf("duración inválida %v (no puede ser negativa)", cfg.Duration)
	}

	quicPorts, err := parsePortList(cfg.QUICPortsRaw)
	if err != nil {
		return cfg, fmt.Errorf("--quic-ports inválido: %w", err)
	}
	cfg.QUICPorts = quicPorts

	failOn, err := parseFailOnVerdicts(cfg.FailOnRaw)
	if err != nil {
		return cfg, fmt.Errorf("--fail-on inválido: %w", err)
	}
	cfg.FailOn = failOn

	ex, err := probe.ParseExclusions(cfg.ExcludeRaw)
	if err != nil {
		return cfg, err
	}
	cfg.Exclusions = ex

	kb, err := clientcap.LoadKB(cfg.AppsDBPath)
	if err != nil {
		return cfg, err
	}
	cfg.KB = kb

	return cfg, nil
}

func parsePortList(raw string) ([]uint16, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, fmt.Errorf("lista de puertos vacía")
	}
	var ports []uint16
	for _, part := range strings.Split(trimmed, ",") {
		tok := strings.TrimSpace(part)
		if tok == "" {
			return nil, fmt.Errorf("puerto vacío en %q", raw)
		}
		n, err := strconv.Atoi(tok)
		if err != nil || n < 1 || n > 65535 {
			return nil, fmt.Errorf("puerto inválido %q (debe estar entre 1 y 65535)", tok)
		}
		ports = append(ports, uint16(n))
	}
	return ports, nil
}

func parseFailOnVerdicts(raw string) (map[model.Verdict]struct{}, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, nil
	}
	out := make(map[model.Verdict]struct{})
	for _, part := range strings.Split(trimmed, ",") {
		tok := strings.TrimSpace(part)
		if tok == "" {
			continue
		}
		v := model.Verdict(tok)
		if !model.IsValidVerdict(v) {
			return nil, fmt.Errorf("veredicto desconocido %q", tok)
		}
		out[v] = struct{}{}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("lista de veredictos vacía")
	}
	return out, nil
}

func defaultSnapshotCoordinator(cfg cliConfig) (*coordinator, *store.Store) {
	st := store.New()
	poller := sockets.NewPoller(
		sockets.WithInterval(cfg.Interval),
		sockets.WithQUICPorts(cfg.QUICPorts),
	)
	resolver := names.NewResolver(names.WithLookupTimeout(1200 * time.Millisecond))
	sched := probe.NewScheduler(probe.SchedulerConfig{
		QUICPorts:  cfg.QUICPorts,
		NoPrivate:  cfg.NoPrivate,
		NoSSH:      cfg.NoSSH,
		Exclusions: cfg.Exclusions,
	})
	detector := clientcap.NewDetector(clientcap.WithKB(cfg.KB))
	capMgr := capture.NewManager(capture.ManagerConfig{
		QUICPorts: cfg.QUICPorts,
	})
	coord := newCoordinator(poller, resolver, sched, detector, st).withCapture(capMgr)
	return coord, st
}

func defaultProbeScheduler(cfg probe.SchedulerConfig) *probe.Scheduler {
	return probe.NewScheduler(cfg)
}

func runSnapshotCmd(cfg cliConfig, stdout, stderr io.Writer) int {
	coord, st := newSnapshotCoordinatorFn(cfg)
	defer st.Close()

	baseCtx, stopSig := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stopSig()

	if cfg.Capture {
		capSt := coord.SetCapture(baseCtx, true)
		if capSt.State == model.CaptureStateNoDisponible {
			warnCaptureUnavailable(stderr, capSt)
		}
		defer coord.stopCaptureLoop()
	}

	probeWaitBudget := probe.DefaultTimeout + 2*time.Second
	if cfg.Duration > 0 {
		obsCtx, obsCancel := context.WithTimeout(baseCtx, cfg.Duration)
		defer obsCancel()

		if err := coord.pollAndEnrichOnce(obsCtx); err != nil && !errors.Is(err, context.DeadlineExceeded) && !errors.Is(err, context.Canceled) {
			fmt.Fprintf(stderr, "error: obteniendo snapshot: %v\n", err)
			return 1
		}

		ticker := time.NewTicker(cfg.Interval)
		defer ticker.Stop()
	loop:
		for {
			select {
			case <-obsCtx.Done():
				break loop
			case <-ticker.C:
				_ = coord.pollAndEnrichOnce(obsCtx)
			}
		}

		// Final enrichment pass bounded by probe timeout + 2s.
		finalCtx, finalCancel := context.WithTimeout(baseCtx, probeWaitBudget)
		defer finalCancel()
		coord.flushPendingObservations(finalCtx)
		_ = coord.pollAndEnrichOnce(finalCtx)
	} else {
		ctx, cancel := context.WithTimeout(baseCtx, probeWaitBudget)
		defer cancel()
		if err := coord.pollAndEnrichOnce(ctx); err != nil {
			fmt.Fprintf(stderr, "error: obteniendo snapshot: %v\n", err)
			return 1
		}
	}

	snap := st.Snapshot()

	if cfg.CBOMMode {
		raw, err := server.ExportCBOMWithOptions(snap, server.CBOMOptions{ToolVersion: version, Anonymize: cfg.Anonymize})
		if err != nil {
			fmt.Fprintf(stderr, "error: generando CBOM: %v\n", err)
			return 1
		}
		if _, err := stdout.Write(raw); err != nil {
			fmt.Fprintf(stderr, "error: escribiendo CBOM: %v\n", err)
			return 1
		}
	} else {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(snap); err != nil {
			fmt.Fprintf(stderr, "error: escribiendo JSON: %v\n", err)
			return 1
		}
	}

	if len(cfg.FailOn) > 0 {
		for _, c := range snap.Connections {
			if _, hit := cfg.FailOn[c.Verdict]; hit {
				return exitCodeFailOn
			}
		}
	}
	return 0
}

func runLocalServer(cfg cliConfig, stdout, stderr io.Writer) error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return runLocalServerWithContext(ctx, cfg, stdout, stderr)
}

func runLocalServerWithContext(ctx context.Context, cfg cliConfig, stdout, stderr io.Writer) error {
	addr := fmt.Sprintf("127.0.0.1:%d", cfg.Port)
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		if cfg.Port != 0 {
			return fmt.Errorf("el puerto %d ya está ocupado o no disponible en 127.0.0.1 (%w)", cfg.Port, err)
		}
		return fmt.Errorf("no se pudo escuchar en 127.0.0.1 (%w)", err)
	}
	defer ln.Close()

	boundPort := ln.Addr().(*net.TCPAddr).Port
	token, err := server.GenerateToken()
	if err != nil {
		return err
	}

	st := store.New()
	defer st.Close()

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
	if cfg.Capture {
		capSt := coord.SetCapture(ctx, true)
		if capSt.State == model.CaptureStateNoDisponible {
			warnCaptureUnavailable(stderr, capSt)
		}
	}

	go coord.runBackground(ctx)

	handler := server.NewHandler(server.Config{
		Store:            st,
		Scheduler:        sched,
		ProbeDestination: coord.ProbeDestination,
		SetCapture: func(enabled bool) model.CaptureStatus {
			return coord.SetCapture(ctx, enabled)
		},
		CheckCaptureReadiness: coord.CheckCaptureReadiness,
		ToolVersion:           version,
		Port:                  boundPort,
		Token:                 token,
		StaticFS:              web.StaticFS(),
	})

	httpSrv := &http.Server{
		Handler:           handler,
		ReadHeaderTimeout: 5 * time.Second,
	}

	startupURL := fmt.Sprintf("http://127.0.0.1:%d/?t=%s", boundPort, token)
	// Do not print the session token during normal use; the browser receives the one-time
	// bootstrap URL directly. Keep it in stdout only for --no-browser, where the user needs
	// the URL to open the local GUI manually.
	displayURL := fmt.Sprintf("http://127.0.0.1:%d/", boundPort)
	if cfg.NoBrowser {
		displayURL = startupURL
	}
	fmt.Fprintf(stdout, "pqc-monitor escuchando en %s\n", displayURL)

	if !cfg.NoBrowser {
		if err := openBrowserFn(startupURL); err != nil {
			fmt.Fprintf(stderr, "aviso: no se pudo abrir el navegador automáticamente (%v)\n", err)
		}
	}

	errCh := make(chan error, 1)
	go func() {
		if err := httpSrv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
		close(errCh)
	}()

	select {
	case <-ctx.Done():
		shutCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = httpSrv.Shutdown(shutCtx)
		coord.stopCaptureLoop()
		return nil
	case err := <-errCh:
		coord.stopCaptureLoop()
		return err
	}
}

func runProbeCmd(args []string, stdout, stderr io.Writer) int {
	jsonMode := false
	quicMode := false
	failOnRaw := ""
	var positional []string

	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "--json" || a == "-json":
			jsonMode = true
		case a == "--quic" || a == "-quic":
			quicMode = true
		case a == "--fail-on" || a == "-fail-on":
			if i+1 >= len(args) {
				fmt.Fprintln(stderr, "error: --fail-on requiere una lista de veredictos")
				return 2
			}
			i++
			failOnRaw = args[i]
		case strings.HasPrefix(a, "--fail-on="):
			failOnRaw = strings.TrimPrefix(a, "--fail-on=")
		case strings.HasPrefix(a, "-fail-on="):
			failOnRaw = strings.TrimPrefix(a, "-fail-on=")
		case a == "-h" || a == "--help":
			fmt.Fprintln(stdout, "Uso: pqc-monitor probe [--quic] [--json] [--fail-on VEREDICTOS] HOST[:PORT] [HOST[:PORT]...]")
			return 0
		default:
			if strings.HasPrefix(a, "-") {
				fmt.Fprintf(stderr, "flag desconocido en probe: %s\n", a)
				return 2
			}
			positional = append(positional, a)
		}
	}

	failOn, err := parseFailOnVerdicts(failOnRaw)
	if err != nil {
		fmt.Fprintf(stderr, "error: --fail-on inválido: %v\n", err)
		return 2
	}

	if len(positional) == 0 {
		fmt.Fprintln(stderr, "uso: pqc-monitor probe [--quic] [--json] [--fail-on VEREDICTOS] HOST[:PORT] [HOST[:PORT]...]")
		return 2
	}

	type targetSpec struct {
		host string
		port uint16
	}
	targets := make([]targetSpec, len(positional))
	for i, raw := range positional {
		h, p, err := probe.ParseHostPort(raw)
		if err != nil {
			fmt.Fprintf(stderr, "error: %v\n", err)
			return 2
		}
		targets[i] = targetSpec{host: h, port: p}
	}

	transport := model.TransportTCP
	if quicMode {
		transport = model.TransportQUIC
	}

	sched := newProbeSchedulerFn(probe.SchedulerConfig{})
	results := make([]model.ProbeResult, len(targets))
	var wg sync.WaitGroup
	for i, tgt := range targets {
		wg.Add(1)
		go func(idx int, t targetSpec) {
			defer wg.Done()
			results[idx] = sched.ProbeManualWithTransport(context.Background(), t.host, t.port, transport)
		}(i, tgt)
	}
	wg.Wait()

	hasError := false
	hasFailOn := false
	for _, res := range results {
		if res.Error != "" {
			hasError = true
		}
		if len(failOn) > 0 {
			v := model.Combine(res.ServerState, model.ClientDesconocido)
			if _, hit := failOn[v]; hit {
				hasFailOn = true
			}
		}
	}

	if jsonMode {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		if len(results) == 1 {
			_ = enc.Encode(results[0])
		} else {
			_ = enc.Encode(results)
		}
	} else {
		for idx, res := range results {
			if idx > 0 {
				fmt.Fprintln(stdout)
			}
			if res.Error != "" {
				fmt.Fprintf(stderr, "error sondeando %s:%d: %s\n", sanitizeTerminalText(res.Host), res.Port, sanitizeTerminalText(res.Error))
				continue
			}
			printProbeText(stdout, res)
		}
	}

	if hasFailOn {
		return exitCodeFailOn
	}
	if hasError {
		return 1
	}
	return 0
}

// sanitizeTerminalText escapes ASCII control characters, C1 controls and Unicode bidi
// controls from remote or untrusted values before printing them to a terminal or Markdown.
// Printable text (including Spanish accents) is left unchanged.
func sanitizeTerminalText(s string) string {
	var b strings.Builder
	for _, r := range s {
		switch {
		case r < 0x20 || r == 0x7f || (r >= 0x80 && r <= 0x9f):
			fmt.Fprintf(&b, "\\u%04x", r)
		case (r >= 0x202a && r <= 0x202e) || (r >= 0x2066 && r <= 0x2069):
			fmt.Fprintf(&b, "\\u%04x", r)
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

func printProbeText(w io.Writer, res model.ProbeResult) {
	safe := sanitizeTerminalText
	fmt.Fprintf(w, "Destino:     %s:%d\n", safe(res.Host), res.Port)
	if res.Transport != "" {
		fmt.Fprintf(w, "Transporte:  %s\n", strings.ToUpper(res.Transport))
	}
	fmt.Fprintf(w, "Protocolo:   %s\n", strings.ToUpper(res.Protocol))
	fmt.Fprintf(w, "Estado:      %s\n", res.ServerState)
	if res.Reason != "" {
		fmt.Fprintf(w, "Motivo:      %s\n", safe(res.Reason))
	}

	if res.Protocol == "tls" {
		fmt.Fprintf(w, "Versión TLS: %s\n", safe(res.TLSVersionName))
		if res.CurveName != "" {
			fmt.Fprintf(w, "Grupo KEX:   %s (0x%04x)\n", safe(res.CurveName), res.CurveID)
		}
		if res.CipherSuite != "" {
			fmt.Fprintf(w, "Suite:       %s\n", safe(res.CipherSuite))
		}
		if res.Certificate != nil {
			c := res.Certificate
			validity := "válido"
			if !c.Valid {
				validity = fmt.Sprintf("no válido (%s)", safe(c.VerifyError))
			}
			fmt.Fprintf(w, "Certificado: %s (%s %d bits, %s)\n", safe(c.Subject), safe(c.KeyAlgorithm), c.KeySize, safe(c.SignatureAlgorithm))
			fmt.Fprintf(w, "Emisor:      %s\n", safe(c.Issuer))
			fmt.Fprintf(w, "Vence:       %s\n", c.NotAfter.Format(time.RFC3339))
			fmt.Fprintf(w, "Confianza:   %s\n", validity)
		}
	}

	if res.Protocol == "ssh" {
		if res.SSHBanner != "" {
			fmt.Fprintf(w, "Banner SSH:  %s\n", safe(res.SSHBanner))
		}
		if len(res.SSHKEXAlgorithms) > 0 {
			fmt.Fprintf(w, "KEX SSH:     %s\n", safe(strings.Join(res.SSHKEXAlgorithms, ", ")))
		}
		if len(res.SSHHostKeyAlgorithms) > 0 {
			fmt.Fprintf(w, "Host keys:   %s\n", safe(strings.Join(res.SSHHostKeyAlgorithms, ", ")))
		}
	}
}

// warnCaptureUnavailable tells the CLI user why passive capture could not start and, when
// available, the OS-specific steps to enable it (e.g. installing Npcap on Windows).
func warnCaptureUnavailable(w io.Writer, st model.CaptureStatus) {
	fmt.Fprintf(w, "aviso: captura pasiva no disponible (%s); continuando en modo estimado\n", st.Reason)
	if instr := strings.TrimSpace(st.Instructions); instr != "" {
		fmt.Fprintf(w, "  cómo habilitarla: %s\n", instr)
	}
}
