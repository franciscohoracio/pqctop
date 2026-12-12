package model

import (
	"path"
	"strings"
)

// userToolExactNames lists interactive user apps and developer CLI tools that MUST
// stay classified as user applications even when installed inside system directories
// (such as /usr/bin, /System/Volumes/Preboot/Cryptexes/.../Safari.app, or System32).
var userToolExactNames = map[string]struct{}{
	"safari":             {},
	"ssh":                {},
	"ssh.exe":            {},
	"openssh":            {},
	"curl":               {},
	"curl.exe":           {},
	"git":                {},
	"git.exe":            {},
	"scp":                {},
	"scp.exe":            {},
	"sftp":               {},
	"sftp.exe":           {},
	"rsync":              {},
	"node":               {},
	"node.exe":           {},
	"go":                 {},
	"go.exe":             {},
	"brew":               {},
	"arc":                {},
	"opera":              {},
	"opera.exe":          {},
	"vivaldi":            {},
	"vivaldi.exe":        {},
	"code":               {},
	"code.exe":           {},
	"visual studio code": {},
	"slack":              {},
	"slack.exe":          {},
	"discord":            {},
	"discord.exe":        {},
}

var userToolPrefixes = []string{
	"python",
	"google chrome",
	"microsoft edge",
	"firefox",
	"brave",
	"zoom",
	"teams",
	"ms-teams",
}

// systemExactNames covers well-known OS background services and daemons across
// macOS, Windows, and Linux.
var systemExactNames = map[string]struct{}{
	// macOS daemons
	"trustd":               {},
	"nsurlsessiond":        {},
	"cloudd":               {},
	"apsd":                 {},
	"mdnsresponder":        {},
	"rapportd":             {},
	"identityservicesd":    {},
	"softwareupdated":      {},
	"parsecd":              {},
	"geod":                 {},
	"locationd":            {},
	"symptomsd":            {},
	"timed":                {},
	"ocspd":                {},
	"securityd":            {},
	"akd":                  {},
	"bird":                 {},
	"callservicesd":        {},
	"imagent":              {},
	"networkserviceproxy":  {},
	"neagent":              {},
	"nesessionmanager":     {},
	"configd":              {},
	"airportd":             {},
	"bluetoothd":           {},
	"coreaudiod":           {},
	"sharingd":             {},
	"siriknowledged":       {},
	"assistantd":           {},
	"weatherd":             {},
	// Windows system services
	"svchost.exe":            {},
	"svchost":                {},
	"lsass.exe":              {},
	"lsass":                  {},
	"services.exe":           {},
	"wininit.exe":            {},
	"csrss.exe":              {},
	"smss.exe":               {},
	"spoolsv.exe":            {},
	"searchhost.exe":         {},
	"searchindexer.exe":      {},
	"runtimebroker.exe":      {},
	"wmiprvse.exe":           {},
	"msmpeng.exe":            {},
	"nissrv.exe":             {},
	"smartscreen.exe":        {},
	"backgroundtaskhost.exe": {},
	"taskhostw.exe":          {},
	"sihost.exe":             {},
	"dashost.exe":            {},
	"dllhost.exe":            {},
	"system":                 {},
	"ntoskrnl.exe":           {},
	// Linux daemons
	"networkmanager":  {},
	"avahi-daemon":    {},
	"wpa_supplicant":  {},
	"dbus-daemon":     {},
	"dbus-broker":     {},
	"packagekitd":     {},
	"snapd":           {},
	"polkitd":         {},
	"udisksd":         {},
	"rsyslogd":        {},
	"cron":            {},
	"crond":           {},
	"dhclient":        {},
	"dhcpcd":          {},
	"chronyd":         {},
	"ntpd":            {},
	"fwupd":           {},
	"unattended-upgr": {},
	"apt-helper":      {},
}

// systemPathFragments matches normalized (lowercase, forward-slash) executable paths
// belonging to OS system directories across macOS, Windows, and Linux.
var systemPathFragments = []string{
	// macOS
	"/system/",
	"/usr/libexec/",
	"/usr/sbin/",
	"/sbin/",
	"/library/apple/",
	// Windows
	"/windows/system32/",
	"/windows/syswow64/",
	"/windows/systemapps/",
	"/windows/servicing/",
	"/programdata/microsoft/windows defender/",
	// Linux
	"/usr/lib/systemd/",
	"/lib/systemd/",
}

// IsSystemComponent classifies whether a process belongs to the operating system
// (background daemon, XPC service, OS subsystem) rather than an interactive user app.
// Rules are evaluated uniformly across macOS, Windows, and Linux paths/names so the
// behavior is portable and deterministic regardless of host OS.
func IsSystemComponent(appName, executable string) bool {
	normName := strings.ToLower(strings.TrimSpace(appName))
	normExec := normalizeExecPath(executable)
	baseExec := ""
	if normExec != "" {
		baseExec = path.Base(normExec)
	}

	// 1. Explicit user-tool exclusions always win.
	if isExplicitUserTool(normName) || isExplicitUserTool(baseExec) {
		return false
	}

	// 2. Known OS daemon names and prefixes.
	if isSystemProcessName(normName) || isSystemProcessName(baseExec) {
		return true
	}

	// 3. System directory path prefixes / fragments.
	if normExec != "" {
		for _, frag := range systemPathFragments {
			if strings.HasPrefix(normExec, frag) || strings.Contains(normExec, frag) {
				return true
			}
		}
	}

	return false
}

func normalizeExecPath(p string) string {
	p = strings.TrimSpace(p)
	if p == "" {
		return ""
	}
	p = strings.ReplaceAll(p, "\\", "/")
	p = strings.ToLower(p)
	// Strip Windows drive prefix like "c:" so "/windows/system32/..." matches cleanly.
	if len(p) >= 2 && p[1] == ':' && p[0] >= 'a' && p[0] <= 'z' {
		p = p[2:]
	}
	return p
}

func isExplicitUserTool(name string) bool {
	if name == "" {
		return false
	}
	if _, ok := userToolExactNames[name]; ok {
		return true
	}
	for _, p := range userToolPrefixes {
		if strings.HasPrefix(name, p) {
			return true
		}
	}
	return false
}

func isSystemProcessName(name string) bool {
	if name == "" {
		return false
	}
	if _, ok := systemExactNames[name]; ok {
		return true
	}
	if strings.HasPrefix(name, "com.apple.") || strings.HasSuffix(name, ".xpc") {
		return true
	}
	if strings.HasPrefix(name, "systemd-") {
		return true
	}
	return false
}
