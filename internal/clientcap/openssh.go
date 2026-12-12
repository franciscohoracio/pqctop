package clientcap

import (
	"context"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

var openSSHVersionRe = regexp.MustCompile(`OpenSSH_(?:for_Windows_)?([0-9]+(?:\.[0-9]+)+(?:p[0-9]+)?)`)

// isOpenSSHBinary strictly verifies that exePath points to an ssh client binary.
// No other executable may ever be invoked to detect versions.
func isOpenSSHBinary(exePath string) bool {
	s := strings.TrimSpace(exePath)
	if s == "" {
		return false
	}
	// Handle both Unix and Windows separators for cross-platform safety.
	if idx := strings.LastIndexAny(s, `/\`); idx >= 0 {
		s = s[idx+1:]
	}
	base := filepath.Base(s)
	return strings.EqualFold(base, "ssh") || strings.EqualFold(base, "ssh.exe")
}

// ParseOpenSSHVersion extracts the version string from `ssh -V` output
// (e.g. "OpenSSH_10.0p2, LibreSSL 3.3.6" -> "10.0p2").
func ParseOpenSSHVersion(output string) (string, bool) {
	m := openSSHVersionRe.FindStringSubmatch(output)
	if len(m) < 2 {
		return "", false
	}
	return m[1], true
}

// detectOpenSSHVersion runs `<exePath> -V` exclusively for OpenSSH client binaries.
// This is the ONLY exec.Command invocation permitted for version detection.
func detectOpenSSHVersion(ctx context.Context, exePath string) (string, bool) {
	if !isOpenSSHBinary(exePath) {
		return "", false
	}
	execCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()

	// OpenSSH prints its version to stderr; CombinedOutput captures it safely.
	out, err := exec.CommandContext(execCtx, exePath, "-V").CombinedOutput()
	if err != nil && len(out) == 0 {
		return "", false
	}
	return ParseOpenSSHVersion(string(out))
}
