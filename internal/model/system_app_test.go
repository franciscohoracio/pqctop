package model

import "testing"

func TestIsSystemComponentCrossPlatform(t *testing.T) {
	tests := []struct {
		name       string
		appName    string
		executable string
		want       bool
	}{
		// macOS system components
		{
			name:       "macOS trustd in /usr/libexec",
			appName:    "trustd",
			executable: "/usr/libexec/trustd",
			want:       true,
		},
		{
			name:       "macOS WebKit Networking XPC in Cryptexes",
			appName:    "com.apple.WebKit.Networking",
			executable: "/System/Volumes/Preboot/Cryptexes/OS/System/Library/Frameworks/WebKit.framework/Versions/A/XPCServices/com.apple.WebKit.Networking.xpc/Contents/MacOS/com.apple.WebKit.Networking",
			want:       true,
		},
		{
			name:       "macOS nsurlsessiond by name without path",
			appName:    "nsurlsessiond",
			executable: "",
			want:       true,
		},
		{
			name:       "macOS generic /System daemon",
			appName:    "customd",
			executable: "/System/Library/CoreServices/customd",
			want:       true,
		},
		{
			name:       "macOS /Library/Apple component",
			appName:    "XProtect",
			executable: "/Library/Apple/System/Library/CoreServices/XProtect.app/Contents/MacOS/XProtect",
			want:       true,
		},
		// Windows system components
		{
			name:       "Windows svchost.exe",
			appName:    "svchost.exe",
			executable: `C:\Windows\System32\svchost.exe`,
			want:       true,
		},
		{
			name:       "Windows RuntimeBroker in SysWOW64",
			appName:    "RuntimeBroker.exe",
			executable: `C:\Windows\SysWOW64\RuntimeBroker.exe`,
			want:       true,
		},
		{
			name:       "Windows Defender MsMpEng",
			appName:    "MsMpEng.exe",
			executable: `C:\ProgramData\Microsoft\Windows Defender\Platform\4.18\MsMpEng.exe`,
			want:       true,
		},
		// Linux system components
		{
			name:       "Linux systemd-resolved",
			appName:    "systemd-resolved",
			executable: "/usr/lib/systemd/systemd-resolved",
			want:       true,
		},
		{
			name:       "Linux NetworkManager in /usr/sbin",
			appName:    "NetworkManager",
			executable: "/usr/sbin/NetworkManager",
			want:       true,
		},
		{
			name:       "Linux dbus-daemon without executable",
			appName:    "dbus-daemon",
			executable: "",
			want:       true,
		},
		// User apps and CLI tools (must NOT be classified as system)
		{
			name:       "OpenSSH client in /usr/bin",
			appName:    "OpenSSH",
			executable: "/usr/bin/ssh",
			want:       false,
		},
		{
			name:       "Windows OpenSSH in System32",
			appName:    "OpenSSH",
			executable: `C:\Windows\System32\OpenSSH\ssh.exe`,
			want:       false,
		},
		{
			name:       "macOS Safari in Cryptexes",
			appName:    "Safari",
			executable: "/System/Volumes/Preboot/Cryptexes/App/System/Applications/Safari.app/Contents/MacOS/Safari",
			want:       false,
		},
		{
			name:       "Windows curl in System32",
			appName:    "curl",
			executable: `C:\Windows\System32\curl.exe`,
			want:       false,
		},
		{
			name:       "git CLI",
			appName:    "git",
			executable: "/usr/bin/git",
			want:       false,
		},
		{
			name:       "Google Chrome",
			appName:    "Google Chrome",
			executable: "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
			want:       false,
		},
		{
			name:       "Python runtime",
			appName:    "python3.12",
			executable: "/usr/bin/python3.12",
			want:       false,
		},
		{
			name:       "Unknown custom user app defaults to false",
			appName:    "my-internal-client",
			executable: "/opt/company/bin/my-internal-client",
			want:       false,
		},
		{
			name:       "Empty fields default to false",
			appName:    "",
			executable: "",
			want:       false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := IsSystemComponent(tc.appName, tc.executable)
			if got != tc.want {
				t.Errorf("IsSystemComponent(%q, %q) = %v, want %v", tc.appName, tc.executable, got, tc.want)
			}
		})
	}
}

func TestAggregateAppsPopulatesIsSystemWithoutChangingSeverityOrder(t *testing.T) {
	conns := []Connection{
		{
			AppName:    "trustd",
			Executable: "/usr/libexec/trustd",
			Verdict:    VerdictSinPQCProveedor,
		},
		{
			AppName:    "OpenSSH",
			Executable: "/usr/bin/ssh",
			Verdict:    VerdictProtegida,
			Client:     ClientCapability{Support: ClientSoporta, AppName: "OpenSSH", Version: "10.0"},
		},
		{
			AppName:    "com.apple.WebKit.Networking",
			Executable: "/System/Volumes/Preboot/Cryptexes/OS/System/Library/Frameworks/WebKit.framework/Versions/A/XPCServices/com.apple.WebKit.Networking.xpc/Contents/MacOS/com.apple.WebKit.Networking",
			Verdict:    VerdictLegacy,
		},
	}

	apps := AggregateApps(conns)
	if len(apps) != 3 {
		t.Fatalf("len(apps) = %d, want 3", len(apps))
	}

	// Severity order from AggregateApps must remain unchanged: legacy -> sin-pqc-proveedor -> protegida.
	if apps[0].AppName != "com.apple.WebKit.Networking" || !apps[0].IsSystem {
		t.Errorf("apps[0] = %+v, want WebKit.Networking with IsSystem=true", apps[0])
	}
	if apps[1].AppName != "trustd" || !apps[1].IsSystem {
		t.Errorf("apps[1] = %+v, want trustd with IsSystem=true", apps[1])
	}
	if apps[2].AppName != "OpenSSH" || apps[2].IsSystem {
		t.Errorf("apps[2] = %+v, want OpenSSH with IsSystem=false", apps[2])
	}
}
