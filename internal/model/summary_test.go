package model

import (
	"math"
	"testing"
)

func TestComputeSummaryCoverageAndProtectedOnly(t *testing.T) {
	// 10 connections total:
	// - 3 protegida (only these 3 count as protected -> 30%)
	// - 2 servidor-listo (must NOT count as protected)
	// - 1 actualiza-app
	// - 1 sin-pqc-proveedor (counts as without PQC)
	// - 1 legacy (counts as without PQC)
	// - 2 indeterminado (coverage = (10-2)/10 = 80%)
	conns := []Connection{
		{AppName: "Chrome", Executable: "/bin/chrome", Verdict: VerdictProtegida, Client: ClientCapability{Support: ClientSoporta}},
		{AppName: "Chrome", Executable: "/bin/chrome", Verdict: VerdictProtegida, Client: ClientCapability{Support: ClientSoporta}},
		{AppName: "Chrome", Executable: "/bin/chrome", Verdict: VerdictProtegida, Client: ClientCapability{Support: ClientSoporta}},
		{AppName: "UnknownApp", Executable: "/bin/unknown", Verdict: VerdictServidorListo, Client: ClientCapability{Support: ClientDesconocido}},
		{AppName: "UnknownApp", Executable: "/bin/unknown", Verdict: VerdictServidorListo, Client: ClientCapability{Support: ClientDesconocido}},
		{AppName: "OldChrome", Executable: "/bin/old-chrome", Verdict: VerdictActualizaApp, Client: ClientCapability{Support: ClientNoSoporta, MinVersion: "131"}},
		{AppName: "ProviderApp", Executable: "/bin/provider", Verdict: VerdictSinPQCProveedor, Client: ClientCapability{Support: ClientSoporta}},
		{AppName: "LegacyApp", Executable: "/bin/legacy", Verdict: VerdictLegacy, Client: ClientCapability{Support: ClientSoporta}},
		{AppName: "MysteryApp", Executable: "/bin/mystery", Verdict: VerdictIndeterminado, VerdictReason: "puerto no auditado"},
		{AppName: "MysteryApp", Executable: "/bin/mystery", Verdict: VerdictIndeterminado, VerdictReason: "timeout"},
	}

	apps := AggregateApps(conns)
	summary := ComputeSummary(apps, conns)

	if summary.AppsSeen != 6 {
		t.Errorf("AppsSeen = %d, want 6", summary.AppsSeen)
	}
	if summary.TotalConnections != 10 {
		t.Errorf("TotalConnections = %d, want 10", summary.TotalConnections)
	}
	if summary.ProtectedConnections != 3 {
		t.Errorf("ProtectedConnections = %d, want 3 (only VerdictProtegida)", summary.ProtectedConnections)
	}
	if math.Abs(summary.ProtectedPercent-30.0) > 1e-9 {
		t.Errorf("ProtectedPercent = %.2f, want 30.00", summary.ProtectedPercent)
	}
	if summary.AppsToUpdate != 1 {
		t.Errorf("AppsToUpdate = %d, want 1", summary.AppsToUpdate)
	}
	if summary.DestinationsWithoutPQC != 2 {
		t.Errorf("DestinationsWithoutPQC = %d, want 2 (sin-pqc-proveedor + legacy)", summary.DestinationsWithoutPQC)
	}
	if summary.IndeterminateConnections != 2 {
		t.Errorf("IndeterminateConnections = %d, want 2", summary.IndeterminateConnections)
	}
	if math.Abs(summary.CoveragePercent-80.0) > 1e-9 {
		t.Errorf("CoveragePercent = %.2f, want 80.00", summary.CoveragePercent)
	}

	// Verify apps are ordered by severity (legacy before actualiza-app before sin-pqc-proveedor before servidor-listo before protegida before indeterminado).
	wantOrder := []Verdict{
		VerdictLegacy,
		VerdictActualizaApp,
		VerdictSinPQCProveedor,
		VerdictServidorListo,
		VerdictProtegida,
		VerdictIndeterminado,
	}
	if len(apps) != len(wantOrder) {
		t.Fatalf("len(apps) = %d, want %d", len(apps), len(wantOrder))
	}
	for i, want := range wantOrder {
		if apps[i].WorstVerdict != want {
			t.Errorf("apps[%d].WorstVerdict = %q, want %q", i, apps[i].WorstVerdict, want)
		}
	}
}

func TestComputeSummarySinCifrarAndEmpty(t *testing.T) {
	// Empty input should not divide by zero.
	empty := ComputeSummary(nil, nil)
	if empty.ProtectedPercent != 0 || empty.CoveragePercent != 0 || empty.AppsSeen != 0 {
		t.Errorf("empty summary = %+v, want all zeros", empty)
	}

	// Verify sin-cifrar is counted in DestinationsWithoutPQC and sorted first.
	conns := []Connection{
		{AppName: "SafeApp", Executable: "/bin/safe", Verdict: VerdictProtegida},
		{AppName: "PlainApp", Executable: "/bin/plain", Verdict: VerdictSinCifrar},
	}
	apps := AggregateApps(conns)
	if apps[0].AppName != "PlainApp" || apps[0].WorstVerdict != VerdictSinCifrar {
		t.Errorf("expected PlainApp (sin-cifrar) first, got %+v", apps[0])
	}
	summary := ComputeSummary(apps, conns)
	if summary.DestinationsWithoutPQC != 1 {
		t.Errorf("DestinationsWithoutPQC = %d, want 1", summary.DestinationsWithoutPQC)
	}
	if summary.ProtectedConnections != 1 || summary.ProtectedPercent != 50.0 {
		t.Errorf("Protected = %d (%.1f%%), want 1 (50.0%%)", summary.ProtectedConnections, summary.ProtectedPercent)
	}
}

func TestAggregateAppsTieBreakersAndClientUpgrade(t *testing.T) {
	conns := []Connection{
		// Same app with empty Executable -> bucketed by AppName; second conn upgrades client capability.
		{
			AppName: "my-tool",
			Verdict: VerdictServidorListo,
			Client:  ClientCapability{Support: ClientDesconocido},
		},
		{
			AppName: "my-tool",
			Verdict: VerdictProtegida,
			Client:  ClientCapability{Support: ClientSoporta, AppName: "My Tool Pro", Version: "2.0"},
		},
		// Same severity and same lowercase name, different Executable paths to exercise tie-breakers.
		{
			AppName:    "Alpha",
			Executable: "/opt/b/alpha",
			Verdict:    VerdictProtegida,
			Client:     ClientCapability{Support: ClientSoporta},
		},
		{
			AppName:    "alpha",
			Executable: "/opt/a/alpha",
			Verdict:    VerdictProtegida,
			Client:     ClientCapability{Support: ClientSoporta},
		},
		{
			AppName:    "Beta",
			Executable: "/opt/beta",
			Verdict:    VerdictProtegida,
			Client:     ClientCapability{Support: ClientSoporta},
		},
	}

	apps := AggregateApps(conns)
	if len(apps) != 4 {
		t.Fatalf("len(apps) = %d, want 4", len(apps))
	}

	// Worst verdict first: my-tool has VerdictServidorListo (severity 4) before VerdictProtegida (5).
	if apps[0].AppName != "My Tool Pro" || apps[0].Client.Support != ClientSoporta {
		t.Errorf("expected upgraded client capability on apps[0], got %+v", apps[0])
	}
	// Remaining three all have VerdictProtegida -> sorted by lowercase AppName then Executable.
	if apps[1].Executable != "/opt/a/alpha" || apps[2].Executable != "/opt/b/alpha" || apps[3].AppName != "Beta" {
		t.Errorf("unexpected tie-breaker ordering: %+v", apps[1:])
	}
}

func TestComputeSummaryConfirmedProtectedAndDowngrade(t *testing.T) {
	// Spec scenario: 4 protegida (3 observada, 1 estimada) + 1 posible-downgrade.
	conns := []Connection{
		{AppName: "Chrome", Executable: "/bin/chrome", Verdict: VerdictProtegida, Evidence: EvidenceObservada},
		{AppName: "Chrome", Executable: "/bin/chrome", Verdict: VerdictProtegida, Evidence: EvidenceObservada},
		{AppName: "Chrome", Executable: "/bin/chrome", Verdict: VerdictProtegida, Evidence: EvidenceObservada},
		{AppName: "Firefox", Executable: "/bin/firefox", Verdict: VerdictProtegida, Evidence: EvidenceEstimada},
		{AppName: "Curl", Executable: "/bin/curl", Verdict: VerdictPosibleDowngrade, Evidence: EvidenceObservada},
	}
	apps := AggregateApps(conns)
	s := ComputeSummary(apps, conns)
	if s.ProtectedConnections != 4 {
		t.Errorf("ProtectedConnections = %d, want 4", s.ProtectedConnections)
	}
	if s.ConfirmedProtectedConnections != 3 {
		t.Errorf("ConfirmedProtectedConnections = %d, want 3", s.ConfirmedProtectedConnections)
	}
	if s.PossibleDowngradeConnections != 1 {
		t.Errorf("PossibleDowngradeConnections = %d, want 1", s.PossibleDowngradeConnections)
	}
	if apps[0].WorstVerdict != VerdictPosibleDowngrade {
		t.Errorf("expected posible-downgrade app first, got %q", apps[0].WorstVerdict)
	}
}

