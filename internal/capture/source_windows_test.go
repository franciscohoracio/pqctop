//go:build windows

package capture

import (
	"context"
	"os"
	"path/filepath"
	"strings"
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

func TestBuildNpcapFilterExprIncludesDNS(t *testing.T) {
	expr := buildNpcapFilterExpr(ManagerConfig{TLSPorts: []uint16{443}, QUICPorts: []uint16{443}})
	want := []string{
		"(tcp and (port 443))",
		"(udp and (port 443) and (udp[8] & 0xf0 == 0xc0))",
		"((udp or tcp) and port 53)",
	}
	for _, w := range want {
		if !strings.Contains(expr, w) {
			t.Errorf("filter %q missing %q", expr, w)
		}
	}
	if strings.Count(expr, " or ((udp or tcp) and port 53)") != 1 {
		t.Errorf("DNS clause must be OR-ed exactly once: %q", expr)
	}
}
