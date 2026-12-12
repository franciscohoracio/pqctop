//go:build !darwin && !linux && !windows

package capture

import "runtime"

func defaultOpenSources(_ ManagerConfig) ([]Source, error) {
	return nil, &UnavailableError{
		Reason:       "la captura pasiva no está soportada en este sistema operativo",
		Instructions: PermissionInstructions(runtime.GOOS),
	}
}
