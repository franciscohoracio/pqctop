package clientcap

import (
	"debug/buildinfo"
	"regexp"
	"strings"

	"pqc-monitor/internal/model"
)

const goMinPQCVersion = "1.24"

var (
	goVersionRe     = regexp.MustCompile(`go([0-9]+(?:\.[0-9]+)*)`)
	pseudoVersionRe = regexp.MustCompile(`[0-9]{14}-[0-9a-fA-F]{12}`)
)

// DetectGoBinary inspects exePath with debug/buildinfo and estimates TLS PQC support
// using the Go 1.24 threshold (confidence: media). Returns (cap, true) only for Go binaries.
// The app version comes from the main module's published version when available; the Go
// compiler version is stored separately in the runtime fields.
func DetectGoBinary(exePath string) (model.ClientCapability, bool) {
	if strings.TrimSpace(exePath) == "" {
		return model.ClientCapability{}, false
	}
	info, err := buildinfo.ReadFile(exePath)
	if err != nil || info == nil {
		return model.ClientCapability{}, false
	}
	appVer := ""
	if info.Main.Version != "" {
		appVer = cleanModuleVersion(info.Main.Version)
	}
	return classifyGoVersionWithApp(info.GoVersion, appVer)
}

func classifyGoVersion(rawGoVersion string) (model.ClientCapability, bool) {
	return classifyGoVersionWithApp(rawGoVersion, "")
}

func classifyGoVersionWithApp(rawGoVersion, appVersion string) (model.ClientCapability, bool) {
	m := goVersionRe.FindStringSubmatch(rawGoVersion)
	if len(m) < 2 {
		return model.ClientCapability{}, false
	}
	ver := m[1]
	cmp, err := CompareVersions(ver, goMinPQCVersion)
	if err != nil {
		return model.ClientCapability{}, false
	}

	cap := model.ClientCapability{
		Protocol:          "tls",
		Confidence:        model.ClientConfidenceMedia,
		Source:            "Go " + ver,
		Version:           cleanModuleVersion(appVersion),
		Runtime:           "Go",
		RuntimeVersion:    ver,
		RuntimeMinVersion: goMinPQCVersion,
		Algorithm:         "X25519MLKEM768",
	}
	if cmp >= 0 {
		cap.Support = model.ClientSoporta
	} else {
		cap.Support = model.ClientNoSoporta
	}
	return cap, true
}

// cleanModuleVersion returns a display app version from a Go main module version,
// discarding "(devel)", empty values, build metadata and pseudo-versions.
func cleanModuleVersion(raw string) string {
	v := strings.TrimSpace(raw)
	if v == "" || v == "(devel)" {
		return ""
	}
	v = strings.TrimPrefix(v, "v")
	v = strings.TrimPrefix(v, "V")
	if i := strings.IndexByte(v, '+'); i >= 0 {
		v = v[:i]
	}
	if v == "" || pseudoVersionRe.MatchString(v) {
		return ""
	}
	if _, err := ParseVersionSegments(v); err != nil {
		return ""
	}
	return v
}
