package clientcap

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"howett.net/plist"

	"pqc-monitor/internal/model"
)

func TestGoVersionSeparatedFromRuntime(t *testing.T) {
	noApp, ok := classifyGoVersionWithApp("go1.25.0", "")
	if !ok {
		t.Fatalf("classifyGoVersionWithApp failed")
	}
	if noApp.Version != "" || noApp.MinVersion != "" {
		t.Errorf("app version fields should be empty: %+v", noApp)
	}
	if noApp.Runtime != "Go" || noApp.RuntimeVersion != "1.25.0" || noApp.RuntimeMinVersion != "1.24" {
		t.Errorf("runtime fields = %+v", noApp)
	}

	withApp, ok := classifyGoVersionWithApp("go1.25.0", "v1.68.2")
	if !ok {
		t.Fatalf("classifyGoVersionWithApp failed")
	}
	if withApp.Version != "1.68.2" {
		t.Errorf("Version = %q, want 1.68.2", withApp.Version)
	}
	if withApp.RuntimeVersion != "1.25.0" {
		t.Errorf("RuntimeVersion = %q, want 1.25.0", withApp.RuntimeVersion)
	}
	if withApp.MinVersion != "" {
		t.Errorf("MinVersion should not carry Go minimum: %q", withApp.MinVersion)
	}

	if got := cleanModuleVersion("(devel)"); got != "" {
		t.Errorf("cleanModuleVersion((devel)) = %q, want empty", got)
	}
	if got := cleanModuleVersion("v0.0.0-20240101000000-abcdef123456"); got != "" {
		t.Errorf("pseudo-version not discarded: %q", got)
	}
	if got := cleanModuleVersion("v1.2.3-0.20240101000000-abcdef123456"); got != "" {
		t.Errorf("pseudo-version with prefix not discarded: %q", got)
	}
	if got := cleanModuleVersion("v1.2.3"); got != "1.2.3" {
		t.Errorf("cleanModuleVersion(v1.2.3) = %q, want 1.2.3", got)
	}

	// Real built test binary has no module version: app version empty, runtime populated.
	cap, ok := DetectGoBinary(testGoBinaryPath)
	if !ok {
		t.Fatalf("DetectGoBinary failed")
	}
	if cap.Version != "" {
		t.Errorf("test binary Version = %q, want empty", cap.Version)
	}
	if cap.Runtime != "Go" || cap.RuntimeVersion == "" || cap.RuntimeMinVersion != "1.24" {
		t.Errorf("runtime = %+v", cap)
	}
}

func TestDetectVersionWithoutPQCDataAndKnownWithoutVersion(t *testing.T) {
	ctx := context.Background()
	noGo := func(string) (model.ClientCapability, bool) { return model.ClientCapability{}, false }
	noElectron := func(string) (string, bool) { return "", false }

	// macOS native app version 4.2.1 outside the knowledge base.
	d := NewDetector(
		WithGOOS("darwin"),
		WithOSVersionDetector(func(string) (string, string, bool) { return "4.2.1", "NativeApp", true }),
		WithGoDetector(noGo),
		WithElectronDetector(noElectron),
	)
	cap := d.Detect(ctx, "tls", "NativeApp", "/Applications/NativeApp.app/Contents/MacOS/NativeApp")
	if cap.Version != "4.2.1" || cap.Support != model.ClientDesconocido || cap.Source != "sin datos" {
		t.Errorf("unknown app cap = %+v, want version 4.2.1 desconocido sin datos", cap)
	}

	// Linux Chrome without readable version: known app metadata, capacity unknown.
	d = NewDetector(
		WithGOOS("linux"),
		WithOSVersionDetector(func(string) (string, string, bool) { return "", "", false }),
		WithGoDetector(noGo),
		WithElectronDetector(noElectron),
	)
	cap = d.Detect(ctx, "tls", "google-chrome", "/usr/bin/google-chrome")
	if cap.Support != model.ClientDesconocido || cap.AppName != "Google Chrome" || cap.MinVersion != "131" {
		t.Errorf("Chrome Linux cap = %+v, want desconocido/Google Chrome/131", cap)
	}
	if !strings.Contains(cap.SourceURL, "chromestatus.com") {
		t.Errorf("Chrome Linux SourceURL = %q, want source URL", cap.SourceURL)
	}
}

const testElectronPlist = `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict><key>CFBundleVersion</key><string>%s</string></dict></plist>`

const testAppPlist = `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>CFBundleShortVersionString</key><string>%s</string>
<key>CFBundleName</key><string>%s</string>
</dict></plist>`

func makeTestAppBundle(t *testing.T, root, appName, appVer, electronVer string, withFramework, withAppPlist bool) string {
	t.Helper()
	bundle := filepath.Join(root, appName+".app")
	macOS := filepath.Join(bundle, "Contents", "MacOS")
	if err := os.MkdirAll(macOS, 0o755); err != nil {
		t.Fatal(err)
	}
	if withAppPlist {
		plistPath := filepath.Join(bundle, "Contents", "Info.plist")
		if err := os.WriteFile(plistPath, []byte(fmt.Sprintf(testAppPlist, appVer, appName)), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if withFramework {
		dir := filepath.Join(bundle, "Contents", "Frameworks", "Electron Framework.framework", "Versions", "A", "Resources")
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "Info.plist"), []byte(fmt.Sprintf(testElectronPlist, electronVer)), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	exe := filepath.Join(macOS, appName)
	if err := os.WriteFile(exe, []byte("stub"), 0o755); err != nil {
		t.Fatal(err)
	}
	return exe
}

func TestDetectElectronDarwinBundles(t *testing.T) {
	ctx := context.Background()
	noGo := func(string) (model.ClientCapability, bool) { return model.ClientCapability{}, false }
	noOS := func(string) (string, string, bool) { return "", "", false }

	cases := []struct {
		name       string
		appVer     string
		electron   string
		withFw     bool
		withApp    bool
		wantSource string
		wantSup    model.ClientSupport
		wantVer    string
	}{
		{"modern", "2.4.0", "43.8.9", true, true, "Electron 43.8.9", model.ClientSoporta, "2.4.0"},
		{"old", "", "33.3.0", true, false, "Electron 33.3.0", model.ClientNoSoporta, ""},
		{"missing plist", "", "", false, false, "sin datos", model.ClientDesconocido, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			exe := makeTestAppBundle(t, root, "MyElectronApp", tc.appVer, tc.electron, tc.withFw, tc.withApp)
			osDetector := noOS
			if tc.withApp {
				osDetector = func(string) (string, string, bool) { return tc.appVer, "MyElectronApp", true }
			}
			d := NewDetector(WithGOOS("darwin"), WithOSVersionDetector(osDetector), WithGoDetector(noGo))
			cap := d.Detect(ctx, "tls", "MyElectronApp", exe)
			if cap.Support != tc.wantSup || cap.Source != tc.wantSource || cap.Version != tc.wantVer {
				t.Errorf("cap = %+v, want support=%s source=%q version=%q", cap, tc.wantSup, tc.wantSource, tc.wantVer)
			}
			if tc.withFw {
				if cap.Confidence != model.ClientConfidenceMedia || cap.Runtime != "Electron" || cap.RuntimeMinVersion != "34" {
					t.Errorf("Electron metadata = %+v", cap)
				}
			}
		})
	}

	// Auxiliary process inside a nested helper bundle uses the outer app's Electron version.
	root := t.TempDir()
	outer := makeTestAppBundle(t, root, "OuterApp", "", "43.8.9", true, false)
	_ = outer
	helperExe := filepath.Join(root, "OuterApp.app", "Contents", "Frameworks", "Helper.app", "Contents", "MacOS", "Helper")
	if err := os.MkdirAll(filepath.Dir(helperExe), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(helperExe, []byte("stub"), 0o755); err != nil {
		t.Fatal(err)
	}
	d := NewDetector(WithGOOS("darwin"), WithOSVersionDetector(noOS), WithGoDetector(noGo))
	cap := d.Detect(ctx, "tls", "Helper", helperExe)
	if cap.Source != "Electron 43.8.9" || cap.Support != model.ClientSoporta {
		t.Errorf("helper process cap = %+v", cap)
	}

	// A matching knowledge-base entry prevails over Electron detection.
	kbRoot := t.TempDir()
	chromeExe := makeTestAppBundle(t, kbRoot, "Google Chrome", "120.0.0.0", "43.8.9", true, true)
	d = NewDetector(
		WithGOOS("darwin"),
		WithOSVersionDetector(func(string) (string, string, bool) { return "120.0.0.0", "Google Chrome", true }),
		WithGoDetector(noGo),
	)
	cap = d.Detect(ctx, "tls", "Google Chrome", chromeExe)
	if cap.Support != model.ClientNoSoporta || cap.Source == "Electron 43.8.9" || cap.Runtime == "Electron" {
		t.Errorf("KB should prevail over Electron: %+v", cap)
	}
}

func TestDetectElectronSidecar(t *testing.T) {
	makeDir := func(t *testing.T, versionContent string, withResources string) string {
		t.Helper()
		dir := t.TempDir()
		exe := filepath.Join(dir, "electron-app")
		if err := os.WriteFile(exe, []byte("stub"), 0o755); err != nil {
			t.Fatal(err)
		}
		if versionContent != "" {
			if err := os.WriteFile(filepath.Join(dir, "version"), []byte(versionContent), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		switch withResources {
		case "asar":
			if err := os.MkdirAll(filepath.Join(dir, "resources"), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(dir, "resources", "app.asar"), []byte("x"), 0o644); err != nil {
				t.Fatal(err)
			}
		case "dir":
			if err := os.MkdirAll(filepath.Join(dir, "resources", "app"), 0o755); err != nil {
				t.Fatal(err)
			}
		}
		return exe
	}

	valid := makeDir(t, "43.8.9\n", "asar")
	if got, ok := detectElectronSidecar(valid); !ok || got != "43.8.9" {
		t.Errorf("valid sidecar = (%q, %v), want 43.8.9", got, ok)
	}
	if got, ok := detectElectronSidecar(makeDir(t, "34.0.0", "dir")); !ok || got != "34.0.0" {
		t.Errorf("resources/app sidecar = (%q, %v)", got, ok)
	}
	if _, ok := detectElectronSidecar(makeDir(t, "43.8.9", "")); ok {
		t.Errorf("sidecar without resources should fail")
	}
	if _, ok := detectElectronSidecar(makeDir(t, "not-a-version", "asar")); ok {
		t.Errorf("non-numeric version should fail")
	}

	// Integration through Detector on Linux/Windows path.
	exe := makeDir(t, "30.1.0", "asar")
	d := NewDetector(
		WithGOOS("linux"),
		WithOSVersionDetector(func(string) (string, string, bool) { return "", "", false }),
		WithGoDetector(func(string) (model.ClientCapability, bool) { return model.ClientCapability{}, false }),
	)
	cap := d.Detect(context.Background(), "tls", "electron-app", exe)
	if cap.Source != "Electron 30.1.0" || cap.Support != model.ClientNoSoporta || cap.RuntimeMinVersion != "34" {
		t.Errorf("Detector sidecar cap = %+v", cap)
	}
}

func TestDetectElectronDarwinMatchesInstalledApp(t *testing.T) {
	if runtime.GOOS != "darwin" {
		t.Skip("macOS only")
	}
	matches, _ := filepath.Glob("/Applications/*.app")
	for _, bundle := range matches {
		plistPath := filepath.Join(bundle, filepath.FromSlash(electronFrameworkRel))
		raw, err := os.ReadFile(plistPath)
		if err != nil {
			continue
		}
		var info electronFrameworkPlist
		if _, err := plist.Unmarshal(raw, &info); err != nil || strings.TrimSpace(info.Version) == "" {
			continue
		}
		exe := filepath.Join(bundle, "Contents", "MacOS", strings.TrimSuffix(filepath.Base(bundle), ".app"))
		got, ok := detectElectronDarwin(exe)
		if !ok || got != strings.TrimSpace(info.Version) {
			t.Errorf("%s: detectElectronDarwin = (%q, %v), want %q", bundle, got, ok, info.Version)
		}
		return
	}
	t.Skip("no installed Electron app found in /Applications")
}

func TestEmbeddedKBBraveAndOpera(t *testing.T) {
	kb, err := LoadEmbeddedKB()
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		goos, name, wantID, wantMin string
	}{
		{"darwin", "Brave Browser", "brave", "1.73.86"},
		{"windows", "brave.exe", "brave", "1.73.86"},
		{"linux", "brave-browser", "brave", "1.73.86"},
		{"darwin", "Opera", "opera", "116"},
		{"windows", "opera.exe", "opera", "116"},
		{"linux", "opera", "opera", "116"},
	} {
		entry, ok := kb.Match(tc.goos, "tls", tc.name)
		if !ok || entry.ID != tc.wantID || entry.MinVersion != tc.wantMin {
			t.Errorf("Match(%s,%s) = (%+v,%v), want %s %s", tc.goos, tc.name, entry, ok, tc.wantID, tc.wantMin)
		}
	}
}
