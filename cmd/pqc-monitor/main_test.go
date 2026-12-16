package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"errors"
	"math/big"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"pqc-monitor/internal/capture"
	"pqc-monitor/internal/clientcap"
	"pqc-monitor/internal/model"
	"pqc-monitor/internal/names"
	"pqc-monitor/internal/probe"
	"pqc-monitor/internal/sockets"
	"pqc-monitor/internal/store"
)

func TestParseFlagsValidation(t *testing.T) {
	var stderr bytes.Buffer

	// Valid flags.
	cfg, err := parseFlags([]string{
		"--web",
		"--port", "8123",
		"--no-browser",
		"--interval", "5s",
		"--no-private",
		"--no-ssh",
		"--exclude", "10.0.0.0/8,corp.internal",
	}, &stderr)
	if err != nil {
		t.Fatalf("parseFlags valid failed: %v", err)
	}
	if !cfg.WebMode || cfg.Port != 8123 || !cfg.NoBrowser || !cfg.NoPrivate || !cfg.NoSSH || cfg.Interval.Seconds() != 5 {
		t.Errorf("unexpected parsed config: %+v", cfg)
	}

	// --version short-circuits remaining validation.
	verCfg, err := parseFlags([]string{"--version"}, &stderr)
	if err != nil || !verCfg.ShowVer {
		t.Errorf("expected ShowVer=true without error, got cfg=%+v err=%v", verCfg, err)
	}

	// Unexpected positional arg.
	if _, err := parseFlags([]string{"extra-arg"}, &stderr); err == nil {
		t.Errorf("expected error for unexpected positional argument")
	}

	// macOS Finder -psn_ args are stripped cleanly.
	if got := filterMacFinderArgs([]string{"-psn_0_123456", "--version"}); len(got) != 1 || got[0] != "--version" {
		t.Errorf("filterMacFinderArgs unexpected: %v", got)
	}

	// Invalid CIDR (cli spec scenario).
	if _, err := parseFlags([]string{"--exclude", "10.0.0.0/99"}, &stderr); err == nil || !strings.Contains(err.Error(), "10.0.0.0/99") {
		t.Errorf("expected error identifying 10.0.0.0/99, got %v", err)
	}

	// Invalid apps-db JSON (cli spec scenario).
	badDB := filepath.Join(t.TempDir(), "broken.json")
	_ = os.WriteFile(badDB, []byte("{invalid"), 0o600)
	if _, err := parseFlags([]string{"--apps-db", badDB}, &stderr); err == nil || !strings.Contains(err.Error(), "broken.json") {
		t.Errorf("expected error naming broken.json, got %v", err)
	}

	// Invalid port.
	if _, err := parseFlags([]string{"--port", "70000"}, &stderr); err == nil {
		t.Errorf("expected error for port 70000")
	}
	if _, err := parseFlags([]string{"--port", "-1"}, &stderr); err == nil {
		t.Errorf("expected error for negative port")
	}

	// Invalid interval.
	if _, err := parseFlags([]string{"--interval", "0s"}, &stderr); err == nil {
		t.Errorf("expected error for interval 0s")
	}
}

func TestRunDispatchModes(t *testing.T) {
	// --help returns 0.
	var stdout, stderr bytes.Buffer
	if code := run([]string{"--help"}, &stdout, &stderr); code != 0 {
		t.Errorf("--help exit code = %d, want 0", code)
	}

	// Unknown flag returns 2.
	stdout.Reset()
	stderr.Reset()
	if code := run([]string{"--does-not-exist"}, &stdout, &stderr); code != 2 {
		t.Errorf("unknown flag exit code = %d, want 2", code)
	}

	// --version returns 0 and prints metadata.
	stdout.Reset()
	stderr.Reset()
	if code := run([]string{"--version"}, &stdout, &stderr); code != 0 {
		t.Errorf("--version exit code = %d, want 0", code)
	}
	if !strings.Contains(stdout.String(), "pqc-monitor") || !strings.Contains(stdout.String(), runtime.Version()) {
		t.Errorf("unexpected --version stdout: %q", stdout.String())
	}

	// Default desktop dispatch uses runDesktopAppFn.
	origDesktop := runDesktopAppFn
	defer func() { runDesktopAppFn = origDesktop }()

	runDesktopAppFn = func(_ cliConfig) error { return nil }
	stdout.Reset()
	stderr.Reset()
	if code := run(nil, &stdout, &stderr); code != 0 {
		t.Errorf("desktop success exit code = %d, want 0", code)
	}

	runDesktopAppFn = func(_ cliConfig) error { return errors.New("gui error") }
	stdout.Reset()
	stderr.Reset()
	if code := run(nil, &stdout, &stderr); code != 1 {
		t.Errorf("desktop error exit code = %d, want 1", code)
	}
	if !strings.Contains(stderr.String(), "gui error") {
		t.Errorf("expected stderr to contain gui error, got %q", stderr.String())
	}

	// --web busy port via run() returns 1.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen failed: %v", err)
	}
	defer ln.Close()
	busyPort := ln.Addr().(*net.TCPAddr).Port

	stdout.Reset()
	stderr.Reset()
	if code := run([]string{"--web", "--port", strconv.Itoa(busyPort), "--no-browser"}, &stdout, &stderr); code != 1 {
		t.Errorf("busy port --web exit code = %d, want 1", code)
	}
}

func TestRunJSONSnapshotInProcess(t *testing.T) {
	var stdout, stderr bytes.Buffer
	code := run([]string{"--json", "--no-ssh", "--no-private"}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("--json returned code %d (stderr=%q)", code, stderr.String())
	}
	var snap model.Snapshot
	if err := json.Unmarshal(stdout.Bytes(), &snap); err != nil {
		t.Fatalf("--json invalid JSON: %v\n%s", err, stdout.String())
	}
	if snap.GeneratedAt.IsZero() {
		t.Errorf("expected non-zero GeneratedAt")
	}
}

type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func TestRunLocalServerWithContext(t *testing.T) {
	origOpen := openBrowserFn
	defer func() { openBrowserFn = origOpen }()

	var openMu sync.Mutex
	var openedURL string
	openBrowserFn = func(u string) error {
		openMu.Lock()
		openedURL = u
		openMu.Unlock()
		return errors.New("headless test env")
	}

	kb, err := clientcap.LoadEmbeddedKB()
	if err != nil {
		t.Fatalf("LoadEmbeddedKB failed: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var stdout, stderr syncBuffer
	errCh := make(chan error, 1)
	go func() {
		errCh <- runLocalServerWithContext(ctx, cliConfig{
			WebMode:   true,
			Port:      0,
			NoBrowser: false,
			Interval:  5 * time.Second,
			NoPrivate: true,
			NoSSH:     true,
			KB:        kb,
		}, &stdout, &stderr)
	}()

	// Wait for server URL to be printed.
	deadline := time.Now().Add(3 * time.Second)
	var startupURL string
	for time.Now().Before(deadline) {
		out := stdout.String()
		if idx := strings.Index(out, "http://127.0.0.1:"); idx >= 0 {
			startupURL = strings.TrimSpace(out[idx:])
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if startupURL == "" {
		cancel()
		t.Fatalf("server did not print startup URL in time (stdout=%q, stderr=%q)", stdout.String(), stderr.String())
	}

	// With browser auto-open, stdout must not leak the session token.
	if strings.Contains(startupURL, "?t=") || strings.Contains(startupURL, "=") {
		cancel()
		t.Fatalf("startup URL printed to stdout leaked a query token: %q", startupURL)
	}
	if !strings.HasSuffix(startupURL, "/") {
		cancel()
		t.Fatalf("unexpected startup URL format: %q", startupURL)
	}

	// Wait until openBrowserFn has captured the tokenized bootstrap URL.
	deadline = time.Now().Add(2 * time.Second)
	var gotOpenURL string
	for time.Now().Before(deadline) {
		openMu.Lock()
		gotOpenURL = openedURL
		openMu.Unlock()
		if gotOpenURL != "" {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	base, token, ok := strings.Cut(gotOpenURL, "/?t=")
	if !ok {
		cancel()
		t.Fatalf("unexpected openBrowserFn URL format: %q", gotOpenURL)
	}
	if base != strings.TrimSuffix(startupURL, "/") {
		cancel()
		t.Fatalf("openBrowserFn base = %q, want %q", base, strings.TrimSuffix(startupURL, "/"))
	}

	// Verify /api/snapshot responds 200 when authenticated with the bootstrap token.
	req, _ := http.NewRequest(http.MethodGet, base+"/api/snapshot", nil)
	req.Header.Set("X-PQC-Token", token)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		cancel()
		t.Fatalf("GET /api/snapshot failed: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		cancel()
		t.Fatalf("GET /api/snapshot status = %d, want 200", resp.StatusCode)
	}

	cancel()
	if err := <-errCh; err != nil {
		t.Fatalf("runLocalServerWithContext returned error: %v", err)
	}
	if !strings.Contains(stderr.String(), "aviso: no se pudo abrir el navegador") {
		t.Errorf("expected browser open warning on stderr, got %q", stderr.String())
	}
}

func TestBrowserCommand(t *testing.T) {
	cases := []struct {
		goos     string
		wantCmd  string
		wantArgs []string
		wantErr  bool
	}{
		{"darwin", "open", []string{"http://127.0.0.1:8080"}, false},
		{"linux", "xdg-open", []string{"http://127.0.0.1:8080"}, false},
		{"windows", "rundll32", []string{"url.dll,FileProtocolHandler", "http://127.0.0.1:8080"}, false},
		{"plan9", "", nil, true},
	}
	for _, tc := range cases {
		cmd, args, err := browserCommand(tc.goos, "http://127.0.0.1:8080")
		if tc.wantErr {
			if err == nil {
				t.Errorf("browserCommand(%q): expected error", tc.goos)
			}
			continue
		}
		if err != nil {
			t.Fatalf("browserCommand(%q) unexpected error: %v", tc.goos, err)
		}
		if cmd != tc.wantCmd || len(args) != len(tc.wantArgs) {
			t.Errorf("browserCommand(%q) = (%q, %v), want (%q, %v)", tc.goos, cmd, args, tc.wantCmd, tc.wantArgs)
		}
	}
}

func TestPrintProbeText(t *testing.T) {
	expiry := time.Date(2027, 5, 1, 0, 0, 0, 0, time.UTC)

	// TLS with valid certificate.
	var buf bytes.Buffer
	printProbeText(&buf, model.ProbeResult{
		Host:           "cloudflare.com",
		Port:           443,
		Protocol:       "tls",
		ServerState:    model.ServerStatePQC,
		Reason:         "híbrido ML-KEM",
		TLSVersionName: "TLS 1.3",
		CurveID:        model.CurveX25519MLKEM768,
		CurveName:      "X25519MLKEM768",
		CipherSuite:    "TLS_AES_128_GCM_SHA256",
		Certificate: &model.CertInfo{
			Subject:            "cloudflare.com",
			Issuer:             "WE1",
			KeyAlgorithm:       "ECDSA",
			KeySize:            256,
			SignatureAlgorithm: "ECDSA-SHA256",
			NotAfter:           expiry,
			Valid:              true,
		},
	})
	tlsOut := buf.String()
	for _, want := range []string{"cloudflare.com:443", "TLS", "X25519MLKEM768", "0x11ec", "TLS_AES_128_GCM_SHA256", "válido", "WE1"} {
		if !strings.Contains(tlsOut, want) {
			t.Errorf("TLS printProbeText missing %q in:\n%s", want, tlsOut)
		}
	}

	// TLS with invalid certificate.
	buf.Reset()
	printProbeText(&buf, model.ProbeResult{
		Host:           "selfsigned.test",
		Port:           443,
		Protocol:       "tls",
		ServerState:    model.ServerStateClasico,
		TLSVersionName: "TLS 1.3",
		Certificate: &model.CertInfo{
			Subject:     "selfsigned.test",
			Issuer:      "selfsigned.test",
			NotAfter:    expiry,
			Valid:       false,
			VerifyError: "x509: unknown authority",
		},
	})
	if !strings.Contains(buf.String(), "no válido (x509: unknown authority)") {
		t.Errorf("expected invalid cert error details, got:\n%s", buf.String())
	}

	// SSH output.
	buf.Reset()
	printProbeText(&buf, model.ProbeResult{
		Host:                 "git.example.test",
		Port:                 22,
		Protocol:             "ssh",
		ServerState:          model.ServerStatePQC,
		SSHBanner:            "SSH-2.0-OpenSSH_9.9",
		SSHKEXAlgorithms:     []string{"mlkem768x25519-sha256", "curve25519-sha256"},
		SSHHostKeyAlgorithms: []string{"ssh-ed25519"},
	})
	sshOut := buf.String()
	for _, want := range []string{"SSH", "SSH-2.0-OpenSSH_9.9", "mlkem768x25519-sha256", "ssh-ed25519"} {
		if !strings.Contains(sshOut, want) {
			t.Errorf("SSH printProbeText missing %q in:\n%s", want, sshOut)
		}
	}

	// Remote-controlled ESC/control sequences must be escaped, not emitted raw.
	buf.Reset()
	printProbeText(&buf, model.ProbeResult{
		Host:      "evil.example",
		Port:      22,
		Protocol:  "ssh",
		SSHBanner: "SSH-2.0-\x1b]52;c;cHduZWQ=\x07\x1b[2JOpenSSH",
	})
	out := buf.String()
	if strings.ContainsAny(out, "\x1b\x07") {
		t.Errorf("printProbeText emitted raw terminal control bytes: %q", out)
	}
	if !strings.Contains(out, `\u001b`) {
		t.Errorf("printProbeText did not escape ESC visibly: %q", out)
	}
}

func startLocalTLSServer(t *testing.T) (string, func()) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey failed: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "127.0.0.1"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("CreateCertificate failed: %v", err)
	}
	cert := tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}

	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS13,
	})
	if err != nil {
		t.Fatalf("tls.Listen failed: %v", err)
	}
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_ = c.(*tls.Conn).Handshake()
			}(conn)
		}
	}()
	return ln.Addr().String(), func() { _ = ln.Close() }
}

func TestProbeCmdSuccessLocalTLS(t *testing.T) {
	addr, stop := startLocalTLSServer(t)
	defer stop()

	// Text mode.
	var stdout, stderr bytes.Buffer
	code := run([]string{"probe", addr}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("probe text exit code = %d, want 0 (stderr=%q)", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), "TLS") || !strings.Contains(stdout.String(), addr) {
		t.Errorf("unexpected probe text output:\n%s", stdout.String())
	}

	// JSON mode.
	stdout.Reset()
	stderr.Reset()
	code = run([]string{"probe", "--json", addr}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("probe --json exit code = %d, want 0 (stderr=%q)", code, stderr.String())
	}
	var res model.ProbeResult
	if err := json.Unmarshal(stdout.Bytes(), &res); err != nil {
		t.Fatalf("invalid probe JSON: %v", err)
	}
	if res.Protocol != "tls" || res.Error != "" {
		t.Errorf("unexpected ProbeResult: %+v", res)
	}
}

func TestProbeCmdInvalidHostReturnsNonZero(t *testing.T) {
	var stdout, stderr bytes.Buffer
	code := run([]string{"probe", "host-inexistente.invalid"}, &stdout, &stderr)
	if code == 0 {
		t.Fatalf("expected non-zero exit code for invalid host, got 0 (stdout=%q)", stdout.String())
	}
	if !strings.Contains(stderr.String(), "error") {
		t.Errorf("expected error message on stderr, got %q", stderr.String())
	}
}

func TestProbeCmdInvalidHostJSONReturnsNonZero(t *testing.T) {
	var stdout, stderr bytes.Buffer
	code := run([]string{"probe", "--json", "host-inexistente.invalid"}, &stdout, &stderr)
	if code == 0 {
		t.Fatalf("expected non-zero exit code for invalid host in --json mode")
	}
	var res model.ProbeResult
	if err := json.Unmarshal(stdout.Bytes(), &res); err != nil {
		t.Fatalf("expected valid JSON output even on probe error, got %q (err=%v)", stdout.String(), err)
	}
	if res.Error == "" || res.ServerState != model.ServerStateDesconocido {
		t.Errorf("unexpected ProbeResult: %+v", res)
	}
}

func TestProbeCmdBadArgsAndHelp(t *testing.T) {
	var stdout, stderr bytes.Buffer
	if code := run([]string{"probe", "--help"}, &stdout, &stderr); code != 0 {
		t.Errorf("expected 0 for probe --help, got %d", code)
	}
	if !strings.Contains(stdout.String(), "Uso:") {
		t.Errorf("expected usage message on stdout, got %q", stdout.String())
	}

	stdout.Reset()
	stderr.Reset()
	if code := run([]string{"probe", "--unknown-flag", "example.com"}, &stdout, &stderr); code != 2 {
		t.Errorf("expected 2 for unknown probe flag, got %d", code)
	}

	stdout.Reset()
	stderr.Reset()
	if code := run([]string{"probe"}, &stdout, &stderr); code == 0 {
		t.Errorf("expected non-zero exit code when host is missing")
	}
	stdout.Reset()
	stderr.Reset()
	if code := run([]string{"probe", "example.com:99999"}, &stdout, &stderr); code == 0 {
		t.Errorf("expected non-zero exit code for out-of-range port")
	}
}

func TestBinaryIntegrationVersionJSONAndBusyPort(t *testing.T) {
	binName := "pqc-monitor-test"
	if runtime.GOOS == "windows" {
		binName += ".exe"
	}
	binPath := filepath.Join(t.TempDir(), binName)

	build := exec.Command("go", "build",
		"-ldflags", "-X main.version=0.1.0-test -X main.commit=abc1234",
		"-o", binPath, ".",
	)
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("go build failed: %v\n%s", err, string(out))
	}

	// 1. --version prints version, commit, and Go version with exit code 0.
	out, err := exec.Command(binPath, "--version").CombinedOutput()
	if err != nil {
		t.Fatalf("--version failed: %v\n%s", err, string(out))
	}
	verOut := string(out)
	for _, want := range []string{"0.1.0-test", "abc1234", runtime.Version()} {
		if !strings.Contains(verOut, want) {
			t.Errorf("--version output %q missing %q", verOut, want)
		}
	}

	// 2. --json completes within timeout+2s and outputs valid Snapshot JSON with exit code 0.
	jsonOut, err := exec.Command(binPath, "--json", "--no-ssh").Output()
	if err != nil {
		t.Fatalf("--json failed: %v", err)
	}
	var snap model.Snapshot
	if err := json.Unmarshal(jsonOut, &snap); err != nil {
		t.Fatalf("--json produced invalid JSON: %v\n%s", err, string(jsonOut))
	}
	if snap.GeneratedAt.IsZero() {
		t.Errorf("expected non-zero GeneratedAt in snapshot")
	}

	// 3. Busy port in --web mode returns non-zero exit code with clear message.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen failed: %v", err)
	}
	defer ln.Close()
	busyPort := ln.Addr().(*net.TCPAddr).Port

	busyOut, err := exec.Command(binPath, "--web", "--port", strconv.Itoa(busyPort), "--no-browser").CombinedOutput()
	if err == nil {
		t.Fatalf("expected non-zero exit when port %d is busy", busyPort)
	}
	if !strings.Contains(strings.ToLower(string(busyOut)), "ocupado") {
		t.Errorf("expected clear 'ocupado' error message, got %q", string(busyOut))
	}
}

func TestParseFlagsCaptureQUICCBOMFailOnDuration(t *testing.T) {
	var stderr bytes.Buffer

	// Valid new flags.
	cfg, err := parseFlags([]string{
		"--cbom",
		"--capture",
		"--quic-ports", "443,8443",
		"--fail-on", "sin-cifrar,legacy,posible-downgrade",
		"--duration", "5s",
	}, &stderr)
	if err != nil {
		t.Fatalf("parseFlags valid failed: %v", err)
	}
	if !cfg.CBOMMode || !cfg.Capture || len(cfg.QUICPorts) != 2 || cfg.QUICPorts[1] != 8443 || len(cfg.FailOn) != 3 || cfg.Duration != 5*time.Second {
		t.Errorf("unexpected parsed config: %+v", cfg)
	}

	// Mutually exclusive --json and --cbom -> error and exit code != 0 and != 3.
	var out, errBuf bytes.Buffer
	code := run([]string{"--json", "--cbom"}, &out, &errBuf)
	if code == 0 || code == exitCodeFailOn || !strings.Contains(errBuf.String(), "excluyentes") {
		t.Errorf("--json --cbom: code=%d stderr=%q", code, errBuf.String())
	}

	// --anonymize without --cbom -> error naming the restriction.
	out.Reset()
	errBuf.Reset()
	code = run([]string{"--json", "--anonymize"}, &out, &errBuf)
	if code == 0 || code == exitCodeFailOn || !strings.Contains(errBuf.String(), "--anonymize solo aplica a --cbom") {
		t.Errorf("--json --anonymize: code=%d stderr=%q", code, errBuf.String())
	}

	// Invalid --fail-on verdict -> exit code != 0 and != 3, identifies invalid token.
	out.Reset()
	errBuf.Reset()
	code = run([]string{"--json", "--fail-on", "inseguro"}, &out, &errBuf)
	if code == 0 || code == exitCodeFailOn || !strings.Contains(errBuf.String(), "inseguro") {
		t.Errorf("--fail-on inseguro: code=%d stderr=%q", code, errBuf.String())
	}

	// Invalid --quic-ports -> exit code != 0 and != 3, identifies invalid port 70000.
	out.Reset()
	errBuf.Reset()
	code = run([]string{"--json", "--quic-ports", "443,70000"}, &out, &errBuf)
	if code == 0 || code == exitCodeFailOn || !strings.Contains(errBuf.String(), "70000") {
		t.Errorf("--quic-ports 443,70000: code=%d stderr=%q", code, errBuf.String())
	}

	// Negative --duration -> exit code != 0 and != 3.
	out.Reset()
	errBuf.Reset()
	code = run([]string{"--json", "--duration", "-2s"}, &out, &errBuf)
	if code == 0 || code == exitCodeFailOn {
		t.Errorf("--duration -2s: code=%d stderr=%q", code, errBuf.String())
	}
}

func TestRunSnapshotFailOnCBOMDurationAndCaptureUnavailable(t *testing.T) {
	origFactory := newSnapshotCoordinatorFn
	defer func() { newSnapshotCoordinatorFn = origFactory }()

	makeFakeFactory := func(raws []sockets.RawConnection) func(cliConfig) (*coordinator, *store.Store) {
		return func(cfg cliConfig) (*coordinator, *store.Store) {
			st := store.New()
			poller := sockets.NewPoller(
				sockets.WithInterval(cfg.Interval),
				sockets.WithQUICPorts(cfg.QUICPorts),
				sockets.WithConnLister(func(_ context.Context) ([]sockets.RawConnection, error) {
					return raws, nil
				}),
				sockets.WithProcInspector(func(_ context.Context, _ int32) sockets.ProcessInfo {
					return sockets.ProcessInfo{Name: "chrome", Executable: "/bin/chrome"}
				}),
			)
			resolver := names.NewResolver(
				names.WithDNSCacheReader(func() map[string]string { return map[string]string{"1.1.1.1": "cloudflare.com"} }),
				names.WithLookupBackend(fakeLookupBackend{}),
			)
			sched := probe.NewScheduler(probe.SchedulerConfig{
				QUICPorts: cfg.QUICPorts,
				TLSProbe: func(_ context.Context, host string, port uint16, sni string) model.ProbeResult {
					return model.ProbeResult{
						Host: host, Port: port, Transport: model.TransportTCP, Protocol: "tls", SNI: sni,
						TLSVersion: model.TLSVersion13, TLSVersionName: "TLS 1.3",
						CurveID: model.CurveX25519MLKEM768, CurveName: "X25519MLKEM768", ServerState: model.ServerStatePQC,
					}
				},
			})
			detector := clientcap.NewDetector(
				clientcap.WithGOOS("darwin"),
				clientcap.WithOSVersionDetector(func(string) (string, string, bool) { return "", "", false }),
				clientcap.WithGoDetector(func(string) (model.ClientCapability, bool) { return model.ClientCapability{}, false }),
			)
			capMgr := capture.NewManager(capture.ManagerConfig{
				SourceFactory: func(_ capture.ManagerConfig) ([]capture.Source, error) {
					return nil, &capture.UnavailableError{Reason: "sin permiso de captura", Instructions: "setcap"}
				},
			})
			return newCoordinator(poller, resolver, sched, detector, st).withCapture(capMgr), st
		}
	}

	// 1. Plaintext connection + --fail-on sin-cifrar,legacy -> prints complete JSON and exits with code 3.
	newSnapshotCoordinatorFn = makeFakeFactory([]sockets.RawConnection{
		{PID: 10, Transport: model.TransportTCP, RemoteIP: "198.51.100.1", RemotePort: 80, Status: "ESTABLISHED"},
	})
	var stdout, stderr bytes.Buffer
	code := run([]string{"--json", "--fail-on", "sin-cifrar,legacy"}, &stdout, &stderr)
	if code != exitCodeFailOn {
		t.Fatalf("--json --fail-on hit exit code = %d, want 3 (stderr=%s)", code, stderr.String())
	}
	var snap model.Snapshot
	if err := json.Unmarshal(stdout.Bytes(), &snap); err != nil {
		t.Fatalf("expected full valid JSON on exit 3, err=%v", err)
	}
	if len(snap.Connections) != 1 || snap.Connections[0].Verdict != model.VerdictSinCifrar {
		t.Errorf("unexpected snapshot on exit 3: %+v", snap.Connections)
	}

	// 2. No forbidden verdict -> exit code 0; --capture without permission warns on stderr and sets no-disponible in JSON.
	newSnapshotCoordinatorFn = makeFakeFactory([]sockets.RawConnection{
		{PID: 10, Transport: model.TransportTCP, RemoteIP: "1.1.1.1", RemotePort: 443, Status: "ESTABLISHED"},
	})
	stdout.Reset()
	stderr.Reset()
	code = run([]string{"--json", "--capture", "--duration", "40ms", "--interval", "20ms", "--fail-on", "sin-cifrar"}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("--json --capture --fail-on miss exit code = %d, want 0 (stderr=%s)", code, stderr.String())
	}
	if !strings.Contains(stderr.String(), "sin permiso de captura") {
		t.Errorf("expected capture unavailable warning on stderr, got %q", stderr.String())
	}
	snap = model.Snapshot{}
	if err := json.Unmarshal(stdout.Bytes(), &snap); err != nil {
		t.Fatalf("invalid JSON: %v", err)
	}
	if snap.Capture.State != model.CaptureStateNoDisponible {
		t.Errorf("snap.Capture.State = %q, want no-disponible", snap.Capture.State)
	}

	// 3. --cbom prints valid CycloneDX 1.6 JSON to stdout and exits 0.
	stdout.Reset()
	stderr.Reset()
	code = run([]string{"--cbom"}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("--cbom exit code = %d, want 0 (stderr=%s)", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), `"bomFormat": "CycloneDX"`) || !strings.Contains(stdout.String(), `"specVersion": "1.6"`) {
		t.Errorf("--cbom output not CycloneDX 1.6:\n%s", stdout.String())
	}

	// 4. --cbom --anonymize hides the host name and flags the document as anonymized.
	stdout.Reset()
	stderr.Reset()
	code = run([]string{"--cbom", "--anonymize"}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("--cbom --anonymize exit code = %d, want 0 (stderr=%s)", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), `"name": "equipo-anonimo"`) || !strings.Contains(stdout.String(), `"pqc-monitor:anonymized"`) {
		t.Errorf("--cbom --anonymize output not anonymized:\n%s", stdout.String())
	}
	if h, err := os.Hostname(); err == nil && len(h) > 3 && strings.Contains(stdout.String(), h) {
		t.Errorf("--cbom --anonymize leaks host name %q", h)
	}
}

func TestRunProbeCmdMultiHostQUICAndFailOnCI(t *testing.T) {
	origSched := newProbeSchedulerFn
	defer func() { newProbeSchedulerFn = origSched }()

	newProbeSchedulerFn = func(_ probe.SchedulerConfig) *probe.Scheduler {
		return probe.NewScheduler(probe.SchedulerConfig{
			TLSProbe: func(_ context.Context, host string, port uint16, sni string) model.ProbeResult {
				return model.ProbeResult{
					Host: host, Port: port, Transport: model.TransportTCP, Protocol: "tls", SNI: sni,
					TLSVersion: model.TLSVersion13, TLSVersionName: "TLS 1.3",
					CurveID: model.CurveX25519MLKEM768, CurveName: "X25519MLKEM768", ServerState: model.ServerStatePQC,
				}
			},
			SSHProbe: func(_ context.Context, host string, port uint16) model.ProbeResult {
				return model.ProbeResult{
					Host: host, Port: port, Transport: model.TransportTCP, Protocol: "ssh",
					SSHBanner: "SSH-2.0-OpenSSH_8.9", SSHKEXAlgorithms: []string{"curve25519-sha256"},
					ServerState: model.ServerStateClasico,
				}
			},
			QUICProbe: func(_ context.Context, host string, port uint16, sni string) model.ProbeResult {
				return model.ProbeResult{
					Host: host, Port: port, Transport: model.TransportQUIC, Protocol: "tls", SNI: sni,
					TLSVersion: model.TLSVersion13, TLSVersionName: "TLS 1.3",
					CurveID: model.CurveX25519MLKEM768, CurveName: "X25519MLKEM768", ServerState: model.ServerStatePQC,
				}
			},
		})
	}

	// Spec scenario: Control de servidores propios en CI.
	// api.example.com (pqc -> servidor-listo with unknown client) + git.example.com:22 (clasico -> sin-pqc-proveedor)
	var stdout, stderr bytes.Buffer
	code := runProbeCmd([]string{"--fail-on", "sin-pqc-proveedor,legacy", "api.example.com", "git.example.com:22"}, &stdout, &stderr)
	if code != exitCodeFailOn {
		t.Fatalf("probe --fail-on exit code = %d, want 3 (out=%q err=%q)", code, stdout.String(), stderr.String())
	}
	if !strings.Contains(stdout.String(), "api.example.com:443") || !strings.Contains(stdout.String(), "git.example.com:22") {
		t.Errorf("expected both hosts in output, got:\n%s", stdout.String())
	}

	// Multi-host --json returns JSON array.
	stdout.Reset()
	stderr.Reset()
	code = runProbeCmd([]string{"--json", "--fail-on", "sin-pqc-proveedor", "api.example.com", "git.example.com:22"}, &stdout, &stderr)
	if code != exitCodeFailOn {
		t.Fatalf("probe --json --fail-on exit code = %d, want 3", code)
	}
	var arr []model.ProbeResult
	if err := json.Unmarshal(stdout.Bytes(), &arr); err != nil || len(arr) != 2 {
		t.Fatalf("expected 2-element JSON array, err=%v out=%s", err, stdout.String())
	}

	// --quic probes via QUIC.
	stdout.Reset()
	stderr.Reset()
	code = runProbeCmd([]string{"--quic", "cloudflare.com"}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("probe --quic exit code = %d, want 0", code)
	}
	if !strings.Contains(stdout.String(), "QUIC") || !strings.Contains(stdout.String(), "X25519MLKEM768") {
		t.Errorf("expected QUIC and X25519MLKEM768 in output, got:\n%s", stdout.String())
	}

	// Unknown --fail-on verdict exits with code 2 (not 0 or 3).
	stdout.Reset()
	stderr.Reset()
	code = runProbeCmd([]string{"--fail-on", "desconocido-invalido", "cloudflare.com"}, &stdout, &stderr)
	if code != 2 {
		t.Errorf("invalid --fail-on in probe exit code = %d, want 2", code)
	}
}
