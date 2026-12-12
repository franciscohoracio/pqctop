//go:build windows

package capture

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"pqc-monitor/internal/model"
)

func TestWindowsCaptureUnavailableWithoutNpcap(t *testing.T) {
	sysRoot := os.Getenv("SystemRoot")
	if sysRoot == "" {
		sysRoot = `C:\Windows`
	}
	if _, err := os.Stat(filepath.Join(sysRoot, "System32", "Npcap", "wpcap.dll")); err == nil {
		t.Skip("Npcap is installed on this host")
	}

	mgr := NewManager(ManagerConfig{})
	st := mgr.Start(context.Background())
	defer mgr.Stop()
	if st.State != model.CaptureStateNoDisponible {
		t.Fatalf("State = %q, want %q", st.State, model.CaptureStateNoDisponible)
	}
	if st.Reason != "Npcap no instalado" {
		t.Errorf("Reason = %q, want %q", st.Reason, "Npcap no instalado")
	}
}
