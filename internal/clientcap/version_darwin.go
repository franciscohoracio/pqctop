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
