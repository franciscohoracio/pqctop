package main

import (
	"context"
	"testing"
	"time"

	"pqc-monitor/internal/model"
)

func TestDesktopProbeDestination(t *testing.T) {
	app := newTestDesktopApp(t)
	defer app.shutdown(context.Background())

	app.st.UpsertConnections([]model.Connection{{
		PID: 10, AppName: "app", Executable: "/bin/app", RemoteIP: "203.0.113.10", RemotePort: 443, Active: true,
		FirstSeen: time.Now(), LastSeen: time.Now(),
	}})

	// Foreign destination is rejected without probing.
	if _, err := app.ProbeDestination("203.0.113.99", 443, "tcp", "api.example.com"); err == nil {
		t.Fatalf("expected error for foreign destination")
	}

	res, err := app.ProbeDestination("203.0.113.10", 443, "tcp", "api.example.com")
	if err != nil {
		t.Fatalf("ProbeDestination error: %v", err)
	}
	if !res.Applied || res.ApplyReason == "" || res.ServerState != model.ServerStatePQC {
		t.Errorf("AppliedProbeResult = %+v", res)
	}
	c := app.st.Snapshot().Connections[0]
	if c.Hostname != "api.example.com" || c.NameSource != model.NameSourceUsuario || c.NameConfidence != model.NameConfidenceAproximada {
		t.Errorf("connection name = %q %s %s", c.Hostname, c.NameSource, c.NameConfidence)
	}
	if c.Verdict != model.VerdictServidorListo || c.Evidence != model.EvidenceEstimada {
		t.Errorf("verdict = %q evidence=%q", c.Verdict, c.Evidence)
	}
}
