//go:build windows

package clientcap

import (
	"fmt"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

// vsFixedFileInfo mirrors the Windows VS_FIXEDFILEINFO struct.
type vsFixedFileInfo struct {
	Signature        uint32
	StrucVersion     uint32
	FileVersionMS    uint32
	FileVersionLS    uint32
	ProductVersionMS uint32
	ProductVersionLS uint32
	FileFlagsMask    uint32
	FileFlags        uint32
	FileOS           uint32
	FileType         uint32
	FileSubtype      uint32
	FileDateMS       uint32
	FileDateLS       uint32
}

// detectAppVersion reads ProductVersion (falling back to FileVersion / VS_FIXEDFILEINFO)
// from a Windows PE executable's version resource.
func detectAppVersion(exePath string) (version string, bundleName string, ok bool) {
	if strings.TrimSpace(exePath) == "" {
		return "", "", false
	}

	var zero windows.Handle
	size, err := windows.GetFileVersionInfoSize(exePath, &zero)
	if err != nil || size == 0 {
		return "", "", false
	}

	buf := make([]byte, size)
	if err := windows.GetFileVersionInfo(exePath, 0, size, unsafe.Pointer(&buf[0])); err != nil {
		return "", "", false
	}

	// 1. Try StringFileInfo\ProductVersion (and FileVersion) via VarFileInfo\Translation.
	if ver, found := queryStringVersion(buf); found {
		return ver, "", true
	}

	// 2. Fallback to VS_FIXEDFILEINFO at root "\".
	var fixedPtr *vsFixedFileInfo
	var fixedLen uint32
	if err := windows.VerQueryValue(unsafe.Pointer(&buf[0]), `\`, unsafe.Pointer(&fixedPtr), &fixedLen); err == nil && fixedPtr != nil && fixedLen >= uint32(unsafe.Sizeof(vsFixedFileInfo{})) {
		ms, ls := fixedPtr.ProductVersionMS, fixedPtr.ProductVersionLS
		if ms == 0 && ls == 0 {
			ms, ls = fixedPtr.FileVersionMS, fixedPtr.FileVersionLS
		}
		if ms != 0 || ls != 0 {
			ver := fmt.Sprintf("%d.%d.%d.%d", (ms>>16)&0xffff, ms&0xffff, (ls>>16)&0xffff, ls&0xffff)
			return ver, "", true
		}
	}

	return "", "", false
}

func queryStringVersion(buf []byte) (string, bool) {
	var transPtr *uint16
	var transLen uint32
	if err := windows.VerQueryValue(unsafe.Pointer(&buf[0]), `\VarFileInfo\Translation`, unsafe.Pointer(&transPtr), &transLen); err != nil || transPtr == nil || transLen < 4 {
		return "", false
	}

	pair := unsafe.Slice(transPtr, 2)
	langCode := fmt.Sprintf("%04x%04x", pair[0], pair[1])

	for _, field := range []string{"ProductVersion", "FileVersion"} {
		subBlock := fmt.Sprintf(`\StringFileInfo\%s\%s`, langCode, field)
		var valPtr *uint16
		var valLen uint32
		if err := windows.VerQueryValue(unsafe.Pointer(&buf[0]), subBlock, unsafe.Pointer(&valPtr), &valLen); err == nil && valPtr != nil && valLen > 0 {
			val := strings.TrimSpace(windows.UTF16PtrToString(valPtr))
			if val != "" {
				if _, err := ParseVersionSegments(val); err == nil {
					return val, true
				}
			}
		}
	}

	return "", false
}
