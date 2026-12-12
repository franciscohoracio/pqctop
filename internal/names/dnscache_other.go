//go:build !windows

package names

// readSystemDNSCache returns nil on non-Windows platforms where no unprivileged DNS cache API exists.
func readSystemDNSCache() map[string]string {
	return nil
}
