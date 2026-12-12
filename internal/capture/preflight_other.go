//go:build !darwin && !linux && !windows

package capture

import (
	"runtime"

	"pqc-monitor/internal/model"
)

func checkPreflight() model.CapturePreflight {
	return evaluateUnsupportedPreflight(runtime.GOOS)
}
