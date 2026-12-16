//go:build windows

package capture

import (
	"os"
	"path/filepath"
	"unsafe"

	"pqc-monitor/internal/model"
)

func checkPreflight() model.CapturePreflight {
	f := collectWindowsPreflightFacts()
	return evaluateWindowsPreflight(f)
}

func collectWindowsPreflightFacts() windowsPreflightFacts {
	var f windowsPreflightFacts

	sysRoot := os.Getenv("SystemRoot")
	if sysRoot == "" {
		sysRoot = `C:\Windows`
	}
	dllPath := filepath.Join(sysRoot, "System32", "Npcap", "wpcap.dll")
	if _, err := os.Stat(dllPath); err != nil {
		return f
	}
	f.NpcapDLLFound = true

	lib, err := loadWpcap()
	if err != nil {
		f.NpcapLoadError = err.Error()
		return f
	}

	var alldevs *pcapIf
	errBuf := make([]byte, 256)
	ret, _, _ := lib.findalldevs.Call(
		uintptr(unsafe.Pointer(&alldevs)),
		uintptr(unsafe.Pointer(&errBuf[0])),
	)
	if int32(ret) != 0 || alldevs == nil {
		f.AdminRestricted = true
		f.OpenError = cStringToGo(&errBuf[0], len(errBuf))
		return f
	}
	defer lib.freealldevs.Call(uintptr(unsafe.Pointer(alldevs)))

	var openAttempted bool
	for dev := alldevs; dev != nil; dev = dev.Next {
		if dev.Flags&0x1 != 0 || dev.Addresses == 0 || dev.Name == nil {
			continue
		}
		devName := cStringToGo(dev.Name, 512)
		desc := cStringToGo(dev.Description, 512)
		if desc == "" {
			desc = devName
		}
		f.AdapterCount++
		f.Interfaces = append(f.Interfaces, desc)

		if f.OpenOK {
			continue
		}
		openAttempted = true
		nameBytes := append([]byte(devName), 0)
		openErrBuf := make([]byte, 256)
		handle, _, _ := lib.openLive.Call(
			uintptr(unsafe.Pointer(&nameBytes[0])),
			uintptr(65535),
			uintptr(0),
			uintptr(200),
			uintptr(unsafe.Pointer(&openErrBuf[0])),
		)
		if handle != 0 {
			lib.closeProc.Call(handle)
			f.OpenOK = true
		} else if f.OpenError == "" {
			f.OpenError = cStringToGo(&openErrBuf[0], len(openErrBuf))
		}
	}

	if !f.OpenOK && openAttempted {
		f.AdminRestricted = true
	}
	return f
}
