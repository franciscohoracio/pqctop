//go:build integration

package probe

import (
	"context"
	"testing"
	"time"

	"pqc-monitor/internal/model"
)

func TestProbeQUICCloudflareIntegration(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	res := ProbeQUIC(ctx, "cloudflare.com", 443, "cloudflare.com", WithQUICTimeout(5*time.Second))
	t.Logf("cloudflare.com:443/quic -> state=%s version=%s group=%s (0x%04x) cipher=%s err=%s",
		res.ServerState, res.TLSVersionName, res.CurveName, res.CurveID, res.CipherSuite, res.Error)
	if res.Error != "" {
		t.Fatalf("ProbeQUIC(cloudflare.com) failed: %s", res.Error)
	}
	if res.ServerState != model.ServerStatePQC {
		t.Fatalf("ServerState = %q, want %q", res.ServerState, model.ServerStatePQC)
	}
}
