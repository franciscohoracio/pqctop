package model

import (
	"fmt"
	"strings"
	"testing"
)

func TestRecommendedActionForClientRuntimeAndMinVersion(t *testing.T) {
	goMsg := RecommendedActionForClient(VerdictActualizaApp, EvidenceEstimada, "rclone", ClientCapability{
		Runtime: "Go", RuntimeVersion: "1.22", RuntimeMinVersion: "1.24",
	}, "", "")
	if !strings.Contains(goMsg, "rclone") || !strings.Contains(goMsg, "compilada con Go 1.24 o superior") {
		t.Errorf("Go action = %q, want compiled with Go 1.24", goMsg)
	}
	if strings.Contains(goMsg, "versión 1.24") {
		t.Errorf("Go action presents runtime version as app version: %q", goMsg)
	}

	elMsg := RecommendedActionForClient(VerdictActualizaApp, EvidenceEstimada, "Slack", ClientCapability{
		Runtime: "Electron", RuntimeVersion: "30", RuntimeMinVersion: "34",
	}, "", "")
	if !strings.Contains(elMsg, "basada en Electron 34 o superior") {
		t.Errorf("Electron action = %q, want based on Electron 34", elMsg)
	}

	listoMsg := RecommendedActionForClient(VerdictServidorListo, EvidenceEstimada, "Google Chrome", ClientCapability{
		MinVersion: "131",
	}, "", "")
	if !strings.Contains(listoMsg, "131 o superior") {
		t.Errorf("servidor-listo action = %q, want minimum version 131", listoMsg)
	}
}

func TestAggregateAppsFindingsAndOwners(t *testing.T) {
	var conns []Connection
	for i := 0; i < 80; i++ {
		conns = append(conns, Connection{
			AppName: "Chrome", Executable: "/bin/chrome", Hostname: fmt.Sprintf("p%03d.example.com", i),
			RemotePort: 443, Verdict: VerdictProtegida,
		})
	}
	for _, h := range []string{"c.example.com", "a.example.com", "b.example.com"} {
		conns = append(conns, Connection{AppName: "Chrome", Executable: "/bin/chrome", Hostname: h, RemotePort: 80, Verdict: VerdictSinCifrar})
	}
	for _, h := range []string{"y.example.com", "x.example.com"} {
		conns = append(conns, Connection{AppName: "Chrome", Executable: "/bin/chrome", Hostname: h, RemotePort: 443, Verdict: VerdictSinPQCProveedor})
	}
	apps := AggregateApps(conns)
	if len(apps) != 1 {
		t.Fatalf("apps = %d, want 1", len(apps))
	}
	app := apps[0]
	if len(app.Findings) != 2 {
		t.Fatalf("findings = %+v, want 2", app.Findings)
	}
	f0, f1 := app.Findings[0], app.Findings[1]
	if f0.Verdict != VerdictSinCifrar || f0.Count != 3 || f0.Owner != OwnerUsuario {
		t.Errorf("first finding = %+v, want sin-cifrar/3/usuario", f0)
	}
	wantDests := []string{"a.example.com:80", "b.example.com:80", "c.example.com:80"}
	if strings.Join(f0.Destinations, ",") != strings.Join(wantDests, ",") {
		t.Errorf("first finding destinations = %v, want %v", f0.Destinations, wantDests)
	}
	if f1.Verdict != VerdictSinPQCProveedor || f1.Count != 2 || f1.Owner != OwnerProveedor {
		t.Errorf("second finding = %+v, want sin-pqc-proveedor/2/proveedor", f1)
	}
}

func TestAggregateAppsFindingsMoreDestinationsAndIPs(t *testing.T) {
	var conns []Connection
	for i := 0; i < 5; i++ {
		conns = append(conns, Connection{
			AppName: "App", Executable: "/bin/app", Hostname: fmt.Sprintf("h%d.example.com", 5-i),
			RemotePort: 443, Verdict: VerdictLegacy,
		})
	}
	conns = append(conns, Connection{
		AppName: "App", Executable: "/bin/app", RemoteIP: "203.0.113.9", RemotePort: 443, Verdict: VerdictServidorListo,
	})
	findings := AggregateApps(conns)[0].Findings
	if len(findings) != 2 {
		t.Fatalf("findings = %+v", findings)
	}
	legacy := findings[0]
	if legacy.Verdict != VerdictLegacy || legacy.Count != 5 || len(legacy.Destinations) != 3 || legacy.MoreDestinations != 2 {
		t.Errorf("legacy finding = %+v, want 3 names and 2 more", legacy)
	}
	if legacy.Owner != OwnerProveedor {
		t.Errorf("legacy owner = %q, want proveedor", legacy.Owner)
	}
	if legacy.Destinations[0] != "h1.example.com:443" || legacy.Destinations[2] != "h3.example.com:443" {
		t.Errorf("destinations not alphabetical: %v", legacy.Destinations)
	}
	ready := findings[1]
	if ready.Destinations[0] != "203.0.113.9:443" {
		t.Errorf("unnamed destination = %v, want IP:port", ready.Destinations)
	}
	if ready.Owner != OwnerVerificar {
		t.Errorf("servidor-listo owner = %q, want verificar", ready.Owner)
	}
}

func TestAggregateAppsProtectedHasNoFindings(t *testing.T) {
	conns := []Connection{{AppName: "Safe", Executable: "/bin/safe", Hostname: "safe.example.com", RemotePort: 443, Verdict: VerdictProtegida}}
	app := AggregateApps(conns)[0]
	if len(app.Findings) != 0 {
		t.Errorf("findings = %+v, want empty", app.Findings)
	}
	if strings.Contains(app.Action, "destinos") || !strings.Contains(app.Action, "Protección") {
		t.Errorf("protected action = %q", app.Action)
	}
}

func TestFindingOwnerAllVerdicts(t *testing.T) {
	tests := map[Verdict]string{
		VerdictActualizaApp:     OwnerUsuario,
		VerdictPosibleDowngrade: OwnerUsuario,
		VerdictSinCifrar:        OwnerUsuario,
		VerdictSinPQCProveedor:  OwnerProveedor,
		VerdictLegacy:           OwnerProveedor,
		VerdictServidorListo:    OwnerVerificar,
		VerdictIndeterminado:    OwnerVerificar,
	}
	for v, want := range tests {
		if got := FindingOwner(v); got != want {
			t.Errorf("FindingOwner(%q) = %q, want %q", v, got, want)
		}
	}
}

func TestAppActionScopeAndAppsToUpdate(t *testing.T) {
	var conns []Connection
	for i := 0; i < 82; i++ {
		conns = append(conns, Connection{
			AppName: "Chrome", Executable: "/bin/chrome", Hostname: fmt.Sprintf("ok%02d.example.com", i),
			RemotePort: 443, Verdict: VerdictProtegida,
		})
	}
	for _, h := range []string{"a.example", "b.example", "c.example"} {
		conns = append(conns, Connection{AppName: "Chrome", Executable: "/bin/chrome", Hostname: h, RemotePort: 80, Verdict: VerdictSinCifrar})
	}
	apps := AggregateApps(conns)
	action := apps[0].Action
	if !strings.Contains(action, "3 de 85 destinos") || !strings.Contains(action, "a.example:80") {
		t.Errorf("action = %q, want scope 3 de 85 and destinations", action)
	}

	// Worse verdict hides actualiza-app: action adds update advice and AppsToUpdate counts the app.
	conns = []Connection{
		{AppName: "Google Chrome", Executable: "/bin/chrome", Hostname: "plain.example.com", RemotePort: 80, Verdict: VerdictSinCifrar,
			Client: ClientCapability{Version: "120", MinVersion: "131"}},
	}
	for i := 0; i < 4; i++ {
		conns = append(conns, Connection{
			AppName: "Google Chrome", Executable: "/bin/chrome", Hostname: fmt.Sprintf("srv%d.example.com", i), RemotePort: 443,
			Verdict: VerdictActualizaApp, Client: ClientCapability{Version: "120", MinVersion: "131"},
		})
	}
	apps = AggregateApps(conns)
	if apps[0].WorstVerdict != VerdictSinCifrar {
		t.Fatalf("worst = %q, want sin-cifrar", apps[0].WorstVerdict)
	}
	if !strings.Contains(apps[0].Action, "Además:") || !strings.Contains(apps[0].Action, "131 o superior") {
		t.Errorf("action missing hidden update advice: %q", apps[0].Action)
	}
	summary := ComputeSummary(apps, conns)
	if summary.AppsToUpdate != 1 {
		t.Errorf("AppsToUpdate = %d, want 1", summary.AppsToUpdate)
	}
}

func TestIndeterminateCausesAndNextSteps(t *testing.T) {
	cases := []struct {
		name  string
		probe *ProbeResult
		want  string
	}{
		{"nil", nil, CausePendiente},
		{"pending", &ProbeResult{Pending: true}, CausePendiente},
		{"excluded", &ProbeResult{ServerState: ServerStateExcluido}, CauseExcluido},
		{"not audited", &ProbeResult{ServerState: ServerStateNoAuditado}, CauseNoAuditado},
		{"sni required", &ProbeResult{SNIRequired: true}, CauseFaltaNombre},
		{"error", &ProbeResult{Error: "timeout"}, CauseError},
	}
	for _, tc := range cases {
		if got := IndeterminateCauseOf(tc.probe); got != tc.want {
			t.Errorf("%s: cause = %q, want %q", tc.name, got, tc.want)
		}
	}

	conns := []Connection{
		{AppName: "a", Executable: "/bin/a", Verdict: VerdictIndeterminado, IndeterminateCause: CauseNoAuditado, VerdictReason: "puerto 9000 no auditado"},
		{AppName: "a", Executable: "/bin/a", Verdict: VerdictIndeterminado, IndeterminateCause: CauseNoAuditado},
		{AppName: "a", Executable: "/bin/a", Verdict: VerdictIndeterminado, IndeterminateCause: CauseNoAuditado},
		{AppName: "a", Executable: "/bin/a", Verdict: VerdictIndeterminado, IndeterminateCause: CauseFaltaNombre},
		{AppName: "a", Executable: "/bin/a", Verdict: VerdictIndeterminado, IndeterminateCause: CauseFaltaNombre},
		{AppName: "a", Executable: "/bin/a", Verdict: VerdictIndeterminado, IndeterminateCause: CauseError},
	}
	summary := ComputeSummary(AggregateApps(conns), conns)
	if summary.IndeterminateConnections != 6 || summary.IndeterminateByCause[CauseNoAuditado] != 3 ||
		summary.IndeterminateByCause[CauseFaltaNombre] != 2 || summary.IndeterminateByCause[CauseError] != 1 {
		t.Errorf("cause counts = %+v, total = %d", summary.IndeterminateByCause, summary.IndeterminateConnections)
	}
	sum := 0
	for _, n := range summary.IndeterminateByCause {
		sum += n
	}
	if sum != summary.IndeterminateConnections {
		t.Errorf("sum by cause = %d, want %d", sum, summary.IndeterminateConnections)
	}

	notAudited := RecommendedActionForClient(VerdictIndeterminado, EvidenceEstimada, "a", ClientCapability{}, CauseNoAuditado, "puerto 9000 no auditado")
	if !strings.Contains(notAudited, "9000") || !strings.Contains(notAudited, "prueba manual") {
		t.Errorf("not-audited action = %q", notAudited)
	}
	excluded := RecommendedActionForClient(VerdictIndeterminado, EvidenceEstimada, "a", ClientCapability{}, CauseExcluido, "excluido por configuración")
	if !strings.Contains(excluded, "configuración") || strings.Contains(strings.ToLower(excluded), "prueba manual") {
		t.Errorf("excluded action = %q, must not propose probing", excluded)
	}
	for _, tc := range []struct {
		cause string
		want  string
	}{
		{CausePendiente, "sondeo"},
		{CauseFaltaNombre, "nombre"},
		{CauseError, "reintento"},
	} {
		msg := RecommendedActionForClient(VerdictIndeterminado, EvidenceEstimada, "a", ClientCapability{}, tc.cause, "motivo")
		if !strings.Contains(strings.ToLower(msg), tc.want) {
			t.Errorf("cause %q action = %q, want %q", tc.cause, msg, tc.want)
		}
	}
}
