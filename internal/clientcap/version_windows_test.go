//go:build windows

package clientcap

import (
	"os"
	"path/filepath"
	"testing"
)

func TestDetectAppVersionNotepadWindows(t *testing.T) {
	sysRoot := os.Getenv("SystemRoot")
	if sysRoot == "" {
		sysRoot = `C:\Windows`
	}
	notepad := filepath.Join(sysRoot, "System32", "notepad.exe")
	if _, err := os.Stat(notepad); err != nil {
		t.Skipf("notepad.exe not present at %s: %v", notepad, err)
	}

	ver, _, ok := detectAppVersion(notepad)
	if !ok {
		t.Fatalf("detectAppVersion(%q) returned ok=false", notepad)
	}
	if _, err := ParseVersionSegments(ver); err != nil {
		t.Errorf("invalid version %q from notepad.exe: %v", ver, err)
	}
}
