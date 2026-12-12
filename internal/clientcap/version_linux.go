//go:build !windows && !darwin

package clientcap

// detectAppVersion returns unknown on Linux (per client-capability spec; Go binaries
// and OpenSSH are detected separately).
func detectAppVersion(exePath string) (version string, bundleName string, ok bool) {
	return "", "", false
}
