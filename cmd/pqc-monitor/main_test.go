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

	"pqc-monitor/internal/clientcap"
	"pqc-monitor/internal/model"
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

	// Verify /api/snapshot responds 200 when authenticated with the printed token.
	base, token, ok := strings.Cut(startupURL, "/?t=")
	if !ok {
		cancel()
		t.Fatalf("unexpected startup URL format: %q", startupURL)
	}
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
	openMu.Lock()
	gotOpenURL := openedURL
	openMu.Unlock()
	if gotOpenURL != startupURL {
		t.Errorf("openBrowserFn URL = %q, want %q", gotOpenURL, startupURL)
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
