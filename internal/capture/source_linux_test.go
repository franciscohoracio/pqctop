//go:build linux

package capture

import (
	"context"
	"os"
	"testing"

	"pqc-monitor/internal/model"
)

func TestLinuxCaptureUnavailableWithoutCapNetRaw(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("running as root; unprivileged EPERM test requires non-root user")
	}
	mgr := NewManager(ManagerConfig{})
	st := mgr.Start(context.Background())
	defer mgr.Stop()
	if st.State == model.CaptureStateActiva {
		t.Skip("environment grants cap_net_raw; skipping unprivileged check")
	}
	if st.State != model.CaptureStateNoDisponible {
		t.Fatalf("State = %q, want %q (reason=%q)", st.State, model.CaptureStateNoDisponible, st.Reason)
	}
	if st.Instructions == "" {
		t.Errorf("expected setcap instructions when unavailable")
	}
}
