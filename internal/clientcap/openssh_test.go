package clientcap

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"pqc-monitor/internal/model"
)

func TestParseOpenSSHVersion(t *testing.T) {
	tests := []struct {
		output string
		want   string
		wantOK bool
	}{
		{"OpenSSH_10.0p2, OpenSSL 3.4.0 22 Oct 2024\n", "10.0p2", true},
		{"OpenSSH_9.9p1, LibreSSL 3.3.6\n", "9.9p1", true},
		{"OpenSSH_8.9p1 Ubuntu-3ubuntu0.10, OpenSSL 3.0.2\n", "8.9p1", true},
		{"OpenSSH_for_Windows_9.5p1, LibreSSL 3.8.2\r\n", "9.5p1", true},
		{"Dropbear v2022.83\n", "", false},
	}

	for _, tc := range tests {
		got, ok := ParseOpenSSHVersion(tc.output)
		if ok != tc.wantOK || got != tc.want {
			t.Errorf("ParseOpenSSHVersion(%q) = (%q, %v), want (%q, %v)", tc.output, got, ok, tc.want, tc.wantOK)
		}
	}
}

func TestIsOpenSSHBinaryStrict(t *testing.T) {
	if !isOpenSSHBinary("/usr/bin/ssh") {
		t.Errorf("expected /usr/bin/ssh to be recognized")
	}
	if !isOpenSSHBinary(`C:\Windows\System32\OpenSSH\ssh.exe`) {
		t.Errorf("expected ssh.exe to be recognized")
	}
	for _, other := range []string{"/usr/bin/curl", "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome", "/usr/bin/sshd", "/usr/bin/ssh-agent"} {
		if isOpenSSHBinary(other) {
			t.Errorf("must NOT treat %q as OpenSSH client binary", other)
		}
	}
}

func TestDetectorOpenSSHAndNonSSHNeverExecs(t *testing.T) {
	kb, err := LoadEmbeddedKB()
	if err != nil {
		t.Fatalf("LoadEmbeddedKB failed: %v", err)
	}

	execCalled := false
	det := NewDetector(
		WithKB(kb),
		WithOpenSSHDetector(func(ctx context.Context, exePath string) (string, bool) {
			execCalled = true
			return "10.0p2", true
		}),
		WithOSVersionDetector(func(exePath string) (string, string, bool) {
			return "", "", false
		}),
		WithGoDetector(func(exePath string) (model.ClientCapability, bool) {
			return model.ClientCapability{}, false
		}),
	)

	// Non-ssh binary must never invoke OpenSSH exec hook.
	capNonSSH := det.Detect(context.Background(), "tls", "curl", "/usr/bin/curl")
	if execCalled {
		t.Fatalf("OpenSSH exec detector was called for non-ssh app")
	}
	if capNonSSH.Support != model.ClientDesconocido || capNonSSH.Source != "sin datos" {
		t.Errorf("unexpected capability for unknown app: %+v", capNonSSH)
	}

	// OpenSSH 10.0 client on SSH protocol -> soporta, source "OpenSSH 10.0p2".
	capSSH := det.Detect(context.Background(), "ssh", "ssh", "/usr/bin/ssh")
	if !execCalled {
		t.Fatalf("expected OpenSSH detector to run for /usr/bin/ssh")
	}
	if capSSH.Support != model.ClientSoporta {
		t.Errorf("OpenSSH 10.0p2 Support = %q, want %q", capSSH.Support, model.ClientSoporta)
	}
	if capSSH.Source != "OpenSSH 10.0p2" {
		t.Errorf("OpenSSH Source = %q, want %q", capSSH.Source, "OpenSSH 10.0p2")
	}
}

func TestDetectorCachingVersionsAndFallbacks(t *testing.T) {
	// Create a real temp file so fileMtimeUnixNano exercises stat success + cache hit.
	tmpExe := filepath.Join(t.TempDir(), "chrome")
	if err := os.WriteFile(tmpExe, []byte("bin"), 0o755); err != nil {
		t.Fatal(err)
	}

	osCalls := 0
	det := NewDetector(
		WithGOOS("linux"),
		WithOSVersionDetector(func(exePath string) (string, string, bool) {
			osCalls++
			if exePath == tmpExe {
				return "130.0.0.0", "", true // below Chrome min_version 131
			}
			return "132.0.0.0", "", true
		}),
		WithGoDetector(func(exePath string) (model.ClientCapability, bool) {
			if exePath == "/bin/my-go-tool" {
				return model.ClientCapability{
					Protocol:   "tls",
					Support:    model.ClientSoporta,
					Confidence: model.ClientConfidenceMedia,
					Source:     "Go 1.24.1",
				}, true
			}
			return model.ClientCapability{}, false
		}),
		WithOpenSSHDetector(func(_ context.Context, _ string) (string, bool) {
			return "8.9p1", true // below OpenSSH min_version 9.9
		}),
	)

	// Empty protocol defaults to "tls"; KB match below min_version -> no soporta; second call hits cache.
	cap1 := det.Detect(context.Background(), "", "google-chrome", tmpExe)
	if cap1.Support != model.ClientNoSoporta || cap1.Confidence != model.ClientConfidenceAlta {
		t.Errorf("expected Chrome 130 -> no soporta (alta), got %+v", cap1)
	}
	cap2 := det.Detect(context.Background(), "tls", "google-chrome", tmpExe)
	if cap2 != cap1 || osCalls != 1 {
		t.Errorf("expected cached result with 1 OS call, got osCalls=%d cap=%+v", osCalls, cap2)
	}

	// KB match above min_version -> soporta.
	capNew := det.Detect(context.Background(), "tls", "google-chrome", "/usr/bin/google-chrome-nonexistent")
	if capNew.Support != model.ClientSoporta {
		t.Errorf("expected Chrome 132 -> soporta, got %+v", capNew)
	}

	// OpenSSH below min_version -> no soporta.
	capOldSSH := det.Detect(context.Background(), "ssh", "ssh", "/usr/bin/ssh")
	if capOldSSH.Support != model.ClientNoSoporta || capOldSSH.Source != "OpenSSH 8.9p1" {
		t.Errorf("expected OpenSSH 8.9p1 -> no soporta, got %+v", capOldSSH)
	}

	// Go binary fallback when not in KB.
	capGo := det.Detect(context.Background(), "tls", "my-go-tool", "/bin/my-go-tool")
	if capGo.Support != model.ClientSoporta || capGo.Confidence != model.ClientConfidenceMedia {
		t.Errorf("expected Go binary fallback, got %+v", capGo)
	}

	// isOpenSSHBinary empty string returns false.
	if isOpenSSHBinary("   ") {
		t.Errorf("empty path must not match OpenSSH")
	}
}
