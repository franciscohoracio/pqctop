package server

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"pqc-monitor/internal/model"
	"pqc-monitor/internal/store"
)

func TestExportJSONCaptureStateVersusProvenance(t *testing.T) {
	now := time.Date(2026, 12, 12, 10, 0, 0, 0, time.UTC)
	st := store.New(store.WithClock(func() time.Time { return now }))
	defer st.Close()

	st.SetCaptureStatus(model.CaptureStatus{State: model.CaptureStateActiva, Interfaces: []string{"en0"}})
	now = now.Add(12 * time.Minute)
	st.SetCaptureStatus(model.CaptureStatus{State: model.CaptureStateDesactivada})

	raw, err := ExportJSON(st.Snapshot())
	if err != nil {
		t.Fatal(err)
	}
	var got struct {
		Capture    model.CaptureStatus `json:"capture"`
		Provenance model.Provenance    `json:"provenance"`
	}
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatal(err)
	}
	if got.Capture.State != model.CaptureStateDesactivada {
		t.Errorf("capture.state = %q, want desactivada", got.Capture.State)
	}
	if !got.Provenance.Capture.EverActive || len(got.Provenance.Capture.Periods) != 1 || got.Provenance.Capture.ActiveSeconds != 720 {
		t.Errorf("provenance.capture = %+v, want one 12-minute period", got.Provenance.Capture)
	}
}

// capturedSnapshot builds a snapshot of a session whose capture was active 12 minutes on en0,
// with one observed Chrome connection and one estimated connection probed at 10:05 UTC.
func capturedSnapshot() model.Snapshot {
	start := time.Date(2026, 12, 12, 10, 0, 0, 0, time.UTC)
	end := start.Add(12 * time.Minute)
	probedAt := start.Add(5 * time.Minute)
	observedAt := start.Add(3 * time.Minute)

	conns := []model.Connection{
		{
			PID: 10, AppName: "Google Chrome", Executable: "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
			RemoteIP: "104.16.132.229", RemotePort: 443, Hostname: "cloudflare.com", Transport: model.TransportTCP,
			Evidence: model.EvidenceObservada, Verdict: model.VerdictProtegida,
			Observation: &model.Observation{
				Transport: model.TransportTCP, Protocol: "tls", TLSVersion: model.TLSVersion13,
				SelectedGroupID: model.CurveX25519MLKEM768, SelectedGroup: "X25519MLKEM768", ObservedAt: observedAt,
			},
		},
		{
			PID: 20, AppName: "curl", Executable: "/usr/bin/curl",
			RemoteIP: "93.184.215.14", RemotePort: 443, Hostname: "example.com", Transport: model.TransportTCP,
			Evidence: model.EvidenceEstimada, Verdict: model.VerdictSinPQCProveedor,
			Probe: &model.ProbeResult{Protocol: "tls", ServerState: model.ServerStateClasico, CurveName: "X25519", ProbedAt: probedAt},
			Client: model.ClientCapability{
				Protocol: "tls", Support: model.ClientNoSoporta, Confidence: model.ClientConfidenceAlta,
				Source: "base de conocimiento: curl < 8.13",
			},
		},
	}
	apps := model.AggregateApps(conns)
	history := model.CaptureHistory{
		EverActive: true,
		Periods:    []model.CapturePeriod{{Start: start, End: &end, Interfaces: []string{"en0"}}},
	}
	return model.Snapshot{
		GeneratedAt: end.Add(time.Minute),
		Capture:     model.CaptureStatus{State: model.CaptureStateDesactivada},
		Provenance:  model.ComputeProvenance(conns, history, 12*time.Minute, end.Add(time.Minute)),
		Summary:     model.ComputeSummary(apps, conns),
		Apps:        apps,
		Connections: conns,
	}
}

func TestExportMarkdownProvenanceWithCapture(t *testing.T) {
	md := string(ExportMarkdown(capturedSnapshot()))

	gen := strings.Index(md, "Generado:")
	prov := strings.Index(md, "> **Procedencia:** captura pasiva activa durante 12 min en en0: 1 de 2 conexiones observadas y 1 estimadas por sondeo del servidor y estimación del cliente.")
	summary := strings.Index(md, "## Resumen")
	if gen < 0 || prov < 0 || summary < 0 || !(gen < prov && prov < summary) {
		t.Fatalf("provenance line missing or misplaced:\n%s", md)
	}
	if !strings.Contains(md, "Destinos: 1 sondeados, 0 con error, 0 no auditados") {
		t.Errorf("provenance line lacks probe counts:\n%s", md)
	}
	if !strings.Contains(md, "| Google Chrome | cloudflare.com:443 | tcp | tls | X25519MLKEM768 | observada |") {
		t.Errorf("destinations table lacks observed Chrome row:\n%s", md)
	}
}

func TestExportMarkdownProvenanceWithoutCapture(t *testing.T) {
	snap := capturedSnapshot()
	snap.Provenance = model.ComputeProvenance(snap.Connections, model.CaptureHistory{LastUnavailableReason: "sin permiso de BPF"}, 0, snap.GeneratedAt)
	md := string(ExportMarkdown(snap))
	if !strings.Contains(md, "la captura pasiva no se activó en esta sesión") || !strings.Contains(md, "Último intento de captura: sin permiso de BPF.") {
		t.Errorf("missing no-capture provenance:\n%s", md)
	}
}

func TestExportMarkdownEmptyDestinations(t *testing.T) {
	md := string(ExportMarkdown(model.Snapshot{}))
	if !strings.Contains(md, "## Destinos") || !strings.Contains(md, "Sin conexiones registradas") {
		t.Errorf("empty session must still render the destinations section:\n%s", md)
	}
}

func TestExportCSVProvenanceColumns(t *testing.T) {
	raw, err := ExportCSV(capturedSnapshot())
	if err != nil {
		t.Fatal(err)
	}
	rows, err := csv.NewReader(bytes.NewReader(raw)).ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	header := rows[0]
	if header[10] != "evidencia" {
		t.Fatalf("column 11 = %q, want evidencia (positional compatibility)", header[10])
	}
	wantTail := []string{"fuente_cliente", "confianza_cliente", "sondeado_en", "observado_en"}
	if got := header[len(header)-4:]; strings.Join(got, ",") != strings.Join(wantTail, ",") {
		t.Fatalf("trailing columns = %v, want %v", got, wantTail)
	}

	byApp := map[string][]string{}
	for _, r := range rows[1:] {
		byApp[r[0]] = r
	}
	est := byApp["curl"]
	if est[11] != "base de conocimiento: curl < 8.13" || est[12] != "alta" || est[13] != "2026-12-12T10:05:00Z" || est[14] != "" {
		t.Errorf("estimated row provenance = %v", est[11:])
	}
	obs := byApp["Google Chrome"]
	if obs[10] != "observada" || obs[14] != "2026-12-12T10:03:00Z" || obs[13] != "" {
		t.Errorf("observed row provenance = %v", obs[10:])
	}
}
