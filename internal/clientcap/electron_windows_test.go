//go:build windows

package clientcap

import "testing"

func TestOutermostAppBundleWindows(t *testing.T) {
	exe := `C:\Users\runner\AppData\Local\Temp\MyApp.app\Contents\Frameworks\Helper.app\Contents\MacOS\Helper.exe`
	got, ok := outermostAppBundle(exe)
	want := `C:\Users\runner\AppData\Local\Temp\MyApp.app`
	if !ok || got != want {
		t.Fatalf("outermostAppBundle() = (%q, %v), want (%q, true)", got, ok, want)
	}
	if _, ok := outermostAppBundle(`C:\Windows\System32\notepad.exe`); ok {
		t.Errorf("expected notepad.exe not to match an .app bundle")
	}
}
