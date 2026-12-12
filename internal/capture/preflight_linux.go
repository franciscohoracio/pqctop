//go:build linux

package capture

import (
	"errors"
	"os"
	"path/filepath"
	"syscall"

	"golang.org/x/sys/unix"

	"pqc-monitor/internal/model"
)

func checkPreflight() model.CapturePreflight {
	f := collectLinuxPreflightFacts()
	return evaluateLinuxPreflight(f)
}

func collectLinuxPreflightFacts() linuxPreflightFacts {
	var f linuxPreflightFacts
	f.Interfaces = eligibleInterfaceNames()
	f.IsRoot = os.Geteuid() == 0

	if exe, err := os.Executable(); err == nil && exe != "" {
		if resolved, rErr := filepath.EvalSymlinks(exe); rErr == nil && resolved != "" {
			f.ExecutablePath = resolved
		} else {
			f.ExecutablePath = exe
		}
	}

	if raw, err := os.ReadFile("/proc/self/status"); err == nil {
		if capEff, ok := parseLinuxCapEff(string(raw)); ok {
			f.CapEffKnown = true
			f.HasCapNetRaw = hasLinuxCapNetRaw(capEff)
		}
	}

	if _, err := os.Stat("/.dockerenv"); err == nil {
		f.InContainer = true
	} else if _, err := os.Stat("/run/.containerenv"); err == nil {
		f.InContainer = true
	}
	if _, err := os.Stat("/.flatpak-info"); err == nil {
		f.InFlatpak = true
	}

	// Ground-truth AF_PACKET open & immediate close.
	proto := int(htons(unix.ETH_P_ALL))
	fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, proto)
	if err == nil {
		_ = unix.Close(fd)
		f.AFPacketOK = true
	} else {
		f.AFPacketError = err.Error()
		if errors.Is(err, syscall.EPERM) || errors.Is(err, syscall.EACCES) {
			f.AFPacketPermDenied = true
		}
	}

	return f
}
