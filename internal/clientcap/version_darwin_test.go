//go:build darwin

package clientcap

import (
	"os"
	"testing"
)

func TestOutermostAppBundle(t *testing.T) {
	nested := "/Applications/Google Chrome.app/Contents/Frameworks/Google Chrome Framework.framework/Versions/131.0.6778.85/Helpers/Google Chrome Helper (Aperitif).app/Contents/MacOS/Google Chrome Helper (Aperitif)"
	got, ok := outermostAppBundle(nested)
	if !ok || got != "/Applications/Google Chrome.app" {
		t.Fatalf("outermostAppBundle() = (%q, %v), want (%q, true)", got, ok, "/Applications/Google Chrome.app")
	}

	if _, ok := outermostAppBundle("/usr/bin/ssh"); ok {
		t.Errorf("expected /usr/bin/ssh not to match an .app bundle")
	}
}

func TestDetectAppVersionSafariDarwin(t *testing.T) {
	safariExe := "/Applications/Safari.app/Contents/MacOS/Safari"
	if _, err := os.Stat(safariExe); err != nil {
		t.Skipf("Safari.app not present at %s: %v", safariExe, err)
	}
	ver, name, ok := detectAppVersion(safariExe)
	if !ok {
		t.Fatalf("detectAppVersion(%q) returned ok=false", safariExe)
	}
	if _, err := ParseVersionSegments(ver); err != nil {
		t.Errorf("invalid version %q from Safari Info.plist: %v", ver, err)
	}
	if name == "" {
		t.Errorf("expected non-empty bundle name for Safari")
	}
}
