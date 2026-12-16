package clientcap

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"howett.net/plist"

	"pqc-monitor/internal/model"
)

const (
	electronMinPQCVersion = "34"
	electronFrameworkRel  = "Contents/Frameworks/Electron Framework.framework/Versions/A/Resources/Info.plist"
)

var electronVersionRe = regexp.MustCompile(`^[0-9]+(?:\.[0-9]+)*$`)

type electronFrameworkPlist struct {
	Version string `plist:"CFBundleVersion"`
}

// detectElectronDarwin reads CFBundleVersion from the Electron Framework Info.plist of the
// outermost .app bundle containing exePath. Auxiliary processes inside the bundle therefore
// inherit the containing application's Electron version.
func detectElectronDarwin(exePath string) (string, bool) {
	bundleDir, found := outermostAppBundle(exePath)
	if !found {
		return "", false
	}
	plistPath := filepath.Join(bundleDir, filepath.FromSlash(electronFrameworkRel))
	raw, err := os.ReadFile(plistPath)
	if err != nil {
		return "", false
	}
	var info electronFrameworkPlist
	if _, err := plist.Unmarshal(raw, &info); err != nil {
		return "", false
	}
	return validElectronVersion(info.Version)
}

// detectElectronSidecar reads the "version" file next to the executable on Windows and Linux,
// only when a packaged resources/app.asar or resources/app exists alongside it.
func detectElectronSidecar(exePath string) (string, bool) {
	if strings.TrimSpace(exePath) == "" {
		return "", false
	}
	dir := filepath.Dir(exePath)
	if !hasElectronResources(dir) {
		return "", false
	}
	raw, err := os.ReadFile(filepath.Join(dir, "version"))
	if err != nil {
		return "", false
	}
	return validElectronVersion(string(raw))
}

func hasElectronResources(dir string) bool {
	resources := filepath.Join(dir, "resources")
	if _, err := os.Stat(filepath.Join(resources, "app.asar")); err == nil {
		return true
	}
	if info, err := os.Stat(filepath.Join(resources, "app")); err == nil && info.IsDir() {
		return true
	}
	return false
}

// outermostAppBundle returns the outermost "*.app" bundle directory containing exePath.
// For helper executables inside nested ".app" bundles (e.g. Chrome Helper), this selects
// the parent application's bundle (e.g. "/Applications/Google Chrome.app").
func outermostAppBundle(exePath string) (string, bool) {
	cleaned := filepath.Clean(exePath)
	sep := string(filepath.Separator)
	volume := filepath.VolumeName(cleaned)
	rest := strings.TrimPrefix(cleaned, volume)
	parts := strings.Split(rest, sep)
	var acc string
	if volume != "" {
		acc = volume
		if strings.HasPrefix(rest, sep) {
			acc += sep
		}
	} else if strings.HasPrefix(rest, sep) {
		acc = sep
	}
	for _, part := range parts {
		if part == "" {
			continue
		}
		acc = filepath.Join(acc, part)
		if strings.HasSuffix(strings.ToLower(part), ".app") {
			return acc, true
		}
	}
	return "", false
}

func validElectronVersion(raw string) (string, bool) {
	v := strings.TrimSpace(raw)
	if v == "" || !electronVersionRe.MatchString(v) {
		return "", false
	}
	if _, err := ParseVersionSegments(v); err != nil {
		return "", false
	}
	return v, true
}

// electronCapability builds a media-confidence TLS estimate from an Electron version and the
// optional app version read from the OS metadata.
func electronCapability(electronVersion, appVersion string) (model.ClientCapability, bool) {
	v, ok := validElectronVersion(electronVersion)
	if !ok {
		return model.ClientCapability{}, false
	}
	cmp, err := CompareVersions(v, electronMinPQCVersion)
	if err != nil {
		return model.ClientCapability{}, false
	}
	cap := model.ClientCapability{
		Protocol:          "tls",
		Confidence:        model.ClientConfidenceMedia,
		Source:            "Electron " + v,
		Version:           strings.TrimSpace(appVersion),
		Runtime:           "Electron",
		RuntimeVersion:    v,
		RuntimeMinVersion: electronMinPQCVersion,
		Algorithm:         "X25519MLKEM768",
	}
	if cmp >= 0 {
		cap.Support = model.ClientSoporta
	} else {
		cap.Support = model.ClientNoSoporta
	}
	return cap, true
}
