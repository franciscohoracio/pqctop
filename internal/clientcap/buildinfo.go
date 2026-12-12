package clientcap

import (
	"debug/buildinfo"
	"regexp"
	"strings"

	"pqc-monitor/internal/model"
)

const goMinPQCVersion = "1.24"

var goVersionRe = regexp.MustCompile(`go([0-9]+(?:\.[0-9]+)*)`)

// DetectGoBinary inspects exePath with debug/buildinfo and estimates TLS PQC support
// using the Go 1.24 threshold (confidence: media). Returns (cap, true) only for Go binaries.
func DetectGoBinary(exePath string) (model.ClientCapability, bool) {
	if strings.TrimSpace(exePath) == "" {
		return model.ClientCapability{}, false
	}
	info, err := buildinfo.ReadFile(exePath)
	if err != nil || info == nil {
		return model.ClientCapability{}, false
	}
	return classifyGoVersion(info.GoVersion)
}

func classifyGoVersion(rawGoVersion string) (model.ClientCapability, bool) {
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
		Protocol:   "tls",
		Confidence: model.ClientConfidenceMedia,
		Source:     "Go " + ver,
		Version:    ver,
		MinVersion: goMinPQCVersion,
		Algorithm:  "X25519MLKEM768",
	}
	if cmp >= 0 {
		cap.Support = model.ClientSoporta
	} else {
		cap.Support = model.ClientNoSoporta
	}
	return cap, true
}
