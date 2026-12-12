//go:build darwin

package clientcap

import (
	"os"
	"path/filepath"
	"strings"

	"howett.net/plist"
)

type darwinInfoPlist struct {
	ShortVersion string `plist:"CFBundleShortVersionString"`
	Version      string `plist:"CFBundleVersion"`
	DisplayName  string `plist:"CFBundleDisplayName"`
	BundleName   string `plist:"CFBundleName"`
}

// outermostAppBundle returns the outermost "*.app" bundle directory containing exePath.
// For helper executables inside nested ".app" bundles (e.g. Chrome Helper), this selects
// the parent application's bundle (e.g. "/Applications/Google Chrome.app").
func outermostAppBundle(exePath string) (string, bool) {
	cleaned := filepath.Clean(exePath)
	parts := strings.Split(cleaned, string(filepath.Separator))
	var acc string
	if filepath.IsAbs(cleaned) {
		acc = string(filepath.Separator)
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

// detectAppVersion reads CFBundleShortVersionString from the outermost .app bundle's Info.plist.
func detectAppVersion(exePath string) (version string, bundleName string, ok bool) {
	bundleDir, found := outermostAppBundle(exePath)
	if !found {
		return "", "", false
	}

	plistPath := filepath.Join(bundleDir, "Contents", "Info.plist")
	raw, err := os.ReadFile(plistPath)
	if err != nil {
		return "", "", false
	}

	var info darwinInfoPlist
	if _, err := plist.Unmarshal(raw, &info); err != nil {
		return "", "", false
	}

	ver := strings.TrimSpace(info.ShortVersion)
	if ver == "" {
		ver = strings.TrimSpace(info.Version)
	}
	if ver == "" {
		return "", "", false
	}

	name := strings.TrimSpace(info.DisplayName)
	if name == "" {
		name = strings.TrimSpace(info.BundleName)
	}
	if name == "" {
		base := filepath.Base(bundleDir)
		name = strings.TrimSuffix(base, filepath.Ext(base))
	}

	return ver, name, true
}
