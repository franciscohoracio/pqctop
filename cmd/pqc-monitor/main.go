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
	"strings"
	"syscall"
	"time"

	"pqc-monitor/internal/clientcap"
	"pqc-monitor/internal/model"
	"pqc-monitor/internal/names"
	"pqc-monitor/internal/probe"
	"pqc-monitor/internal/server"
	"pqc-monitor/internal/sockets"
	"pqc-monitor/internal/store"
	"pqc-monitor/web"
)

// Build metadata injected via -ldflags at release time (design D12).
var (
	version = "dev"
	commit  = "none"
	date    = "unknown"

	openBrowserFn   = openBrowser
	runDesktopAppFn = runDesktopApp
)

type cliConfig struct {
	WebMode    bool
	Port       int
	NoBrowser  bool
	Interval   time.Duration
	NoPrivate  bool
	NoSSH      bool
	ExcludeRaw string
	AppsDBPath string
	JSONMode   bool
	ShowVer    bool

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

	if cfg.JSONMode {
		if err := runJSONSnapshot(cfg, stdout); err != nil {
			fmt.Fprintf(stderr, "error: %v\n", err)
			return 1
		}
		return 0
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
	fs.DurationVar(&cfg.Interval, "interval", sockets.DefaultInterval, "intervalo de lectura de conexiones TCP (p. ej. 2s, 5s)")
	fs.BoolVar(&cfg.NoPrivate, "no-private", false, "excluir del sondeo redes privadas (RFC1918/ULA)")
	fs.BoolVar(&cfg.NoSSH, "no-ssh", false, "desactivar el sondeo de destinos SSH")
	fs.StringVar(&cfg.ExcludeRaw, "exclude", "", "lista de hosts o CIDR separados por comas a excluir del sondeo")
	fs.StringVar(&cfg.AppsDBPath, "apps-db", "", "ruta a un archivo apps.json adicional con prioridad sobre el embebido")
	fs.BoolVar(&cfg.JSONMode, "json", false, "emitir snapshot en JSON por stdout y salir sin levantar la GUI")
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

	if cfg.Port < 0 || cfg.Port > 65535 {
		return cfg, fmt.Errorf("puerto inválido %d (debe estar entre 0 y 65535)", cfg.Port)
	}
	if cfg.Interval <= 0 {
		return cfg, fmt.Errorf("intervalo inválido %v (debe ser mayor a 0)", cfg.Interval)
	}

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

func runJSONSnapshot(cfg cliConfig, stdout io.Writer) error {
	// Wait at most probe timeout + 2s per cli spec.
	ctx, cancel := context.WithTimeout(context.Background(), probe.DefaultTimeout+2*time.Second)
	defer cancel()

	st := store.New()
	defer st.Close()

	poller := sockets.NewPoller(sockets.WithInterval(cfg.Interval))
	resolver := names.NewResolver(names.WithLookupTimeout(1200 * time.Millisecond))
	sched := probe.NewScheduler(probe.SchedulerConfig{
		NoPrivate:  cfg.NoPrivate,
		NoSSH:      cfg.NoSSH,
		Exclusions: cfg.Exclusions,
	})
	detector := clientcap.NewDetector(clientcap.WithKB(cfg.KB))

	coord := newCoordinator(poller, resolver, sched, detector, st)
	if err := coord.pollAndEnrichOnce(ctx); err != nil {
		return fmt.Errorf("obteniendo snapshot: %w", err)
	}

	snap := st.Snapshot()
	enc := json.NewEncoder(stdout)
	enc.SetIndent("", "  ")
	return enc.Encode(snap)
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

	poller := sockets.NewPoller(sockets.WithInterval(cfg.Interval))
	resolver := names.NewResolver(names.WithLookupTimeout(1500 * time.Millisecond))
	sched := probe.NewScheduler(probe.SchedulerConfig{
		NoPrivate:  cfg.NoPrivate,
		NoSSH:      cfg.NoSSH,
		Exclusions: cfg.Exclusions,
	})
	detector := clientcap.NewDetector(clientcap.WithKB(cfg.KB))

	coord := newCoordinator(poller, resolver, sched, detector, st)

	go coord.runBackground(ctx)

	handler := server.NewHandler(server.Config{
		Store:     st,
		Scheduler: sched,
		Port:      boundPort,
		Token:     token,
		StaticFS:  web.StaticFS(),
	})

	httpSrv := &http.Server{
		Handler:           handler,
		ReadHeaderTimeout: 5 * time.Second,
	}

	startupURL := fmt.Sprintf("http://127.0.0.1:%d/?t=%s", boundPort, token)
	fmt.Fprintf(stdout, "pqc-monitor escuchando en %s\n", startupURL)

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
		return nil
	case err := <-errCh:
		return err
	}
}

func runProbeCmd(args []string, stdout, stderr io.Writer) int {
	jsonMode := false
	var positional []string
	for _, a := range args {
		switch a {
		case "--json", "-json":
			jsonMode = true
		case "-h", "--help":
			fmt.Fprintln(stdout, "Uso: pqc-monitor probe [--json] HOST[:PORT]")
			return 0
		default:
			if strings.HasPrefix(a, "-") {
				fmt.Fprintf(stderr, "flag desconocido en probe: %s\n", a)
				return 2
			}
			positional = append(positional, a)
		}
	}

	if len(positional) != 1 {
		fmt.Fprintln(stderr, "uso: pqc-monitor probe [--json] HOST[:PORT]")
		return 2
	}

	host, port, err := probe.ParseHostPort(positional[0])
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 2
	}

	sched := probe.NewScheduler(probe.SchedulerConfig{})
	res := sched.ProbeManual(context.Background(), host, port)

	if jsonMode {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(res)
		if res.Error != "" {
			return 1
		}
		return 0
	}

	if res.Error != "" {
		fmt.Fprintf(stderr, "error sondeando %s:%d: %s\n", host, port, res.Error)
		return 1
	}

	printProbeText(stdout, res)
	return 0
}

func printProbeText(w io.Writer, res model.ProbeResult) {
	fmt.Fprintf(w, "Destino:     %s:%d\n", res.Host, res.Port)
	fmt.Fprintf(w, "Protocolo:   %s\n", strings.ToUpper(res.Protocol))
	fmt.Fprintf(w, "Estado:      %s\n", res.ServerState)
	if res.Reason != "" {
		fmt.Fprintf(w, "Motivo:      %s\n", res.Reason)
	}

	if res.Protocol == "tls" {
		fmt.Fprintf(w, "Versión TLS: %s\n", res.TLSVersionName)
		if res.CurveName != "" {
			fmt.Fprintf(w, "Grupo KEX:   %s (0x%04x)\n", res.CurveName, res.CurveID)
		}
		if res.CipherSuite != "" {
			fmt.Fprintf(w, "Suite:       %s\n", res.CipherSuite)
		}
		if res.Certificate != nil {
			c := res.Certificate
			validity := "válido"
			if !c.Valid {
				validity = fmt.Sprintf("no válido (%s)", c.VerifyError)
			}
			fmt.Fprintf(w, "Certificado: %s (%s %d bits, %s)\n", c.Subject, c.KeyAlgorithm, c.KeySize, c.SignatureAlgorithm)
			fmt.Fprintf(w, "Emisor:      %s\n", c.Issuer)
			fmt.Fprintf(w, "Vence:       %s\n", c.NotAfter.Format(time.RFC3339))
			fmt.Fprintf(w, "Confianza:   %s\n", validity)
		}
	}

	if res.Protocol == "ssh" {
		if res.SSHBanner != "" {
			fmt.Fprintf(w, "Banner SSH:  %s\n", res.SSHBanner)
		}
		if len(res.SSHKEXAlgorithms) > 0 {
			fmt.Fprintf(w, "KEX SSH:     %s\n", strings.Join(res.SSHKEXAlgorithms, ", "))
		}
		if len(res.SSHHostKeyAlgorithms) > 0 {
			fmt.Fprintf(w, "Host keys:   %s\n", strings.Join(res.SSHHostKeyAlgorithms, ", "))
		}
	}
}
