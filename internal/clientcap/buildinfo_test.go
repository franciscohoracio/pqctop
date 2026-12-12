package clientcap

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"pqc-monitor/internal/model"
)

var testGoBinaryPath string

func TestMain(m *testing.M) {
	tmpDir, err := os.MkdirTemp("", "pqc-monitor-buildinfo-test-*")
	if err != nil {
		fmt.Fprintf(os.Stderr, "failed to create temp dir: %v\n", err)
		os.Exit(1)
	}

	srcPath := filepath.Join(tmpDir, "main.go")
	src := "package main\nfunc main() {}\n"
	if err := os.WriteFile(srcPath, []byte(src), 0o600); err != nil {
		_ = os.RemoveAll(tmpDir)
		fmt.Fprintf(os.Stderr, "failed to write temp main.go: %v\n", err)
		os.Exit(1)
	}

	binName := "probe_dummy"
	if runtime.GOOS == "windows" {
		binName += ".exe"
	}
	testGoBinaryPath = filepath.Join(tmpDir, binName)

	cmd := exec.Command("go", "build", "-o", testGoBinaryPath, srcPath)
	if out, err := cmd.CombinedOutput(); err != nil {
		_ = os.RemoveAll(tmpDir)
		fmt.Fprintf(os.Stderr, "failed to build test Go binary: %v\n%s\n", err, string(out))
		os.Exit(1)
	}

	code := m.Run()
	_ = os.RemoveAll(tmpDir)
	os.Exit(code)
}

func TestDetectGoBinary(t *testing.T) {
	got, ok := DetectGoBinary(testGoBinaryPath)
	if !ok {
		t.Fatalf("DetectGoBinary(%q) returned ok=false, want true", testGoBinaryPath)
	}
	if got.Support != model.ClientSoporta {
		t.Errorf("Support = %q, want %q", got.Support, model.ClientSoporta)
	}
	if got.Confidence != model.ClientConfidenceMedia {
		t.Errorf("Confidence = %q, want %q", got.Confidence, model.ClientConfidenceMedia)
	}
	if !strings.HasPrefix(got.Source, "Go ") {
		t.Errorf("Source = %q, want prefix 'Go '", got.Source)
	}

	// Non-Go file must return false.
	nonGo := filepath.Join(t.TempDir(), "not-a-binary.txt")
	if err := os.WriteFile(nonGo, []byte("hello"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, ok := DetectGoBinary(nonGo); ok {
		t.Errorf("expected DetectGoBinary to return false for non-Go file")
	}
}

func TestClassifyGoVersionThreshold(t *testing.T) {
	tests := []struct {
		raw         string
		wantOK      bool
		wantSupport model.ClientSupport
		wantSource  string
	}{
		{"go1.25.0", true, model.ClientSoporta, "Go 1.25.0"},
		{"go1.24", true, model.ClientSoporta, "Go 1.24"},
		{"go1.24rc1", true, model.ClientSoporta, "Go 1.24"},
		{"go1.23.6", true, model.ClientNoSoporta, "Go 1.23.6"},
		{"go1.22", true, model.ClientNoSoporta, "Go 1.22"},
		{"not-a-go-version", false, "", ""},
	}

	for _, tc := range tests {
		got, ok := classifyGoVersion(tc.raw)
		if ok != tc.wantOK {
			t.Errorf("classifyGoVersion(%q) ok=%v, want %v", tc.raw, ok, tc.wantOK)
			continue
		}
		if !ok {
			continue
		}
		if got.Support != tc.wantSupport {
			t.Errorf("classifyGoVersion(%q) support=%q, want %q", tc.raw, got.Support, tc.wantSupport)
		}
		if got.Confidence != model.ClientConfidenceMedia {
			t.Errorf("classifyGoVersion(%q) confidence=%q, want %q", tc.raw, got.Confidence, model.ClientConfidenceMedia)
		}
		if got.Source != tc.wantSource {
			t.Errorf("classifyGoVersion(%q) source=%q, want %q", tc.raw, got.Source, tc.wantSource)
		}
	}
}
