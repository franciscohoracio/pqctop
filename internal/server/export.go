package server

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"net"
	"sort"
	"strconv"
	"strings"
	"time"

	"pqc-monitor/internal/model"
)

// ExportJSON renders the complete Snapshot as formatted JSON.
func ExportJSON(snap model.Snapshot) ([]byte, error) {
	raw, err := json.MarshalIndent(snap, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(raw, '\n'), nil
}

// ExportCSV renders one row per connection with the columns required by monitor-ui spec.
// New columns are always appended to preserve positional compatibility:
// app, pid, destino, protocolo, kex_o_grupo, certificado, estado_servidor, capacidad_cliente,
// veredicto, transporte, evidencia, fuente_cliente, confianza_cliente, sondeado_en, observado_en.
// Every cell is passed through csvSafe to neutralize spreadsheet formulas.
func ExportCSV(snap model.Snapshot) ([]byte, error) {
	var buf bytes.Buffer
	cw := csv.NewWriter(&buf)

	header := []string{
		"app",
		"pid",
		"destino",
		"protocolo",
		"kex_o_grupo",
		"certificado",
		"estado_servidor",
		"capacidad_cliente",
		"veredicto",
		"transporte",
		"evidencia",
		"fuente_cliente",
		"confianza_cliente",
		"sondeado_en",
		"observado_en",
	}
	if err := cw.Write(header); err != nil {
		return nil, err
	}

	for _, c := range snap.Connections {
		f := exportFieldsFor(c)
		row := []string{
			f.app,
			strconv.FormatInt(int64(c.PID), 10),
			f.dest,
			f.proto,
			f.kex,
			f.cert,
			f.serverState,
			f.clientCap,
			string(c.Verdict),
			f.transport,
			string(f.evidence),
			c.Client.Source,
			string(c.Client.Confidence),
			f.probedAt,
			f.observedAt,
		}
		for i := range row {
			row[i] = csvSafe(row[i])
		}
		if err := cw.Write(row); err != nil {
			return nil, err
		}
	}

	cw.Flush()
	if err := cw.Error(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// exportFields holds the per-connection values shared by the CSV and Markdown exports.
type exportFields struct {
	app, dest, proto, kex, cert, serverState, clientCap, transport string
	evidence                                                       model.Evidence
	probedAt, observedAt                                           string
}

func exportFieldsFor(c model.Connection) exportFields {
	var f exportFields
	f.app = c.AppName
	if c.Client.AppName != "" {
		f.app = c.Client.AppName
	}

	host := c.RemoteIP
	if c.Hostname != "" {
		host = c.Hostname
	}
	f.dest = net.JoinHostPort(host, strconv.Itoa(int(c.RemotePort)))

	if c.Probe != nil {
		f.proto = c.Probe.Protocol
		f.serverState = string(c.Probe.ServerState)
		switch c.Probe.Protocol {
		case "tls":
			if c.Probe.CurveName != "" {
				f.kex = c.Probe.CurveName
			} else {
				f.kex = c.Probe.CipherSuite
			}
			if c.Probe.Certificate != nil {
				validity := "no válido"
				if c.Probe.Certificate.Valid {
					validity = "válido"
				}
				f.cert = fmt.Sprintf("%s %d (%s)", c.Probe.Certificate.KeyAlgorithm, c.Probe.Certificate.KeySize, validity)
			}
		case "ssh":
			if len(c.Probe.SSHKEXAlgorithms) > 0 {
				f.kex = c.Probe.SSHKEXAlgorithms[0]
			}
			f.cert = c.Probe.SSHBanner
		}
		// Only real probes carry a probe time; port-based classification does not.
		if out := model.ClassifyProbe(c.Probe); (out == model.ProbeOutcomeProbed || out == model.ProbeOutcomeError) && !c.Probe.ProbedAt.IsZero() {
			f.probedAt = c.Probe.ProbedAt.UTC().Format(time.RFC3339)
		}
	}
	if c.Observation != nil {
		if f.proto == "" && c.Observation.Protocol != "" {
			f.proto = c.Observation.Protocol
		}
		if c.Observation.SelectedGroup != "" {
			f.kex = c.Observation.SelectedGroup
		} else if c.Observation.SelectedKEX != "" {
			f.kex = c.Observation.SelectedKEX
		}
		if !c.Observation.ObservedAt.IsZero() {
			f.observedAt = c.Observation.ObservedAt.UTC().Format(time.RFC3339)
		}
	}

	f.clientCap = string(c.Client.Support)
	if c.Client.Version != "" {
		f.clientCap = fmt.Sprintf("%s (%s)", c.Client.Support, c.Client.Version)
	}

	f.transport = c.Transport
	if f.transport == "" {
		f.transport = model.TransportTCP
	}
	f.evidence = c.Evidence
	if f.evidence == "" {
		f.evidence = model.EvidenceEstimada
	}
	return f
}

// formatDuration renders a capture duration for the Markdown report.
func formatDuration(secs int64) string {
	switch {
	case secs < 60:
		return fmt.Sprintf("%d s", secs)
	case secs < 3600:
		return fmt.Sprintf("%d min", secs/60)
	default:
		return fmt.Sprintf("%d h %d min", secs/3600, (secs%3600)/60)
	}
}

// captureInterfaces returns the sorted union of interfaces across capture periods.
func captureInterfaces(h model.CaptureHistory) []string {
	seen := make(map[string]struct{})
	var out []string
	for _, p := range h.Periods {
		for _, iface := range p.Interfaces {
			if _, ok := seen[iface]; !ok {
				seen[iface] = struct{}{}
				out = append(out, iface)
			}
		}
	}
	sort.Strings(out)
	return out
}

// provenanceSentence builds the highlighted provenance line of the Markdown report.
func provenanceSentence(p model.Provenance) string {
	var b strings.Builder
	total := p.Evidence.Observed + p.Evidence.Estimated
	if p.Capture.EverActive {
		fmt.Fprintf(&b, "captura pasiva activa durante %s", formatDuration(p.Capture.ActiveSeconds))
		if ifaces := captureInterfaces(p.Capture); len(ifaces) > 0 {
			fmt.Fprintf(&b, " en %s", escapeMD(strings.Join(ifaces, ", ")))
		}
		fmt.Fprintf(&b, ": %d de %d conexiones observadas y %d estimadas por sondeo del servidor y estimación del cliente.",
			p.Evidence.Observed, total, p.Evidence.Estimated)
	} else {
		fmt.Fprintf(&b, "la captura pasiva no se activó en esta sesión; los veredictos de las %d conexiones son estimados por sondeo del servidor y estimación del cliente.", total)
		if p.Capture.LastUnavailableReason != "" {
			fmt.Fprintf(&b, " Último intento de captura: %s.", escapeMD(p.Capture.LastUnavailableReason))
		}
	}
	fmt.Fprintf(&b, " Destinos: %d sondeados, %d con error, %d no auditados, %d clasificados por puerto y %d pendientes.",
		p.Probes.Probed, p.Probes.Error, p.Probes.NotAudited, p.Probes.ByPort, p.Probes.Pending)
	if p.Probes.OldestProbeAt != nil {
		fmt.Fprintf(&b, " Sondeo más antiguo: %s.", p.Probes.OldestProbeAt.UTC().Format(time.RFC3339))
	}
	return b.String()
}

// connectionsByAppRisk orders connections by their app's position in the risk-ordered app
// list, then by destination, for the Markdown destinations table.
func connectionsByAppRisk(snap model.Snapshot) []model.Connection {
	rank := make(map[string]int, len(snap.Apps))
	for i, a := range snap.Apps {
		key := a.Executable + "\x00" + a.AppName
		if _, ok := rank[key]; !ok {
			rank[key] = i
		}
		if _, ok := rank["\x00"+a.AppName]; !ok {
			rank["\x00"+a.AppName] = i
		}
	}
	appRank := func(c model.Connection) int {
		if r, ok := rank[c.Executable+"\x00"+c.AppName]; ok {
			return r
		}
		if r, ok := rank["\x00"+c.AppName]; ok {
			return r
		}
		return len(snap.Apps)
	}
	conns := append([]model.Connection(nil), snap.Connections...)
	sort.SliceStable(conns, func(i, j int) bool {
		ri, rj := appRank(conns[i]), appRank(conns[j])
		if ri != rj {
			return ri < rj
		}
		di, dj := exportFieldsFor(conns[i]).dest, exportFieldsFor(conns[j]).dest
		if di != dj {
			return di < dj
		}
		return conns[i].Transport < conns[j].Transport
	})
	return conns
}

// ExportMarkdown renders a readable report with summary cards, risk-ordered apps with
// recommended actions, and the honest limitations section.
func ExportMarkdown(snap model.Snapshot) []byte {
	var b strings.Builder

	fmt.Fprintf(&b, "# Reporte pqc-monitor\n\n")
	fmt.Fprintf(&b, "Generado: %s\n\n", snap.GeneratedAt.UTC().Format(time.RFC3339))
	fmt.Fprintf(&b, "> **Procedencia:** %s\n\n", provenanceSentence(snap.Provenance))

	fmt.Fprintf(&b, "## Resumen\n\n")
	fmt.Fprintf(&b, "- **Apps vistas:** %d\n", snap.Summary.AppsSeen)
	fmt.Fprintf(&b, "- **Conexiones protegidas:** %.1f%% (%d/%d; %d confirmadas)\n",
		snap.Summary.ProtectedPercent, snap.Summary.ProtectedConnections, snap.Summary.TotalConnections, snap.Summary.ConfirmedProtectedConnections)
	fmt.Fprintf(&b, "- **Apps por actualizar:** %d\n", snap.Summary.AppsToUpdate)
	fmt.Fprintf(&b, "- **Destinos sin PQC:** %d\n", snap.Summary.DestinationsWithoutPQC)
	fmt.Fprintf(&b, "- **Posibles downgrades:** %d\n", snap.Summary.PossibleDowngradeConnections)
	fmt.Fprintf(&b, "- **Cobertura:** %.1f%%\n\n", snap.Summary.CoveragePercent)

	fmt.Fprintf(&b, "## Aplicaciones por riesgo\n\n")
	if len(snap.Apps) == 0 {
		fmt.Fprintf(&b, "_Sin aplicaciones registradas en esta sesión._\n\n")
	} else {
		fmt.Fprintf(&b, "| Aplicación | Versión | Capacidad cliente | Destinos | Peor veredicto | Acción recomendada |\n")
		fmt.Fprintf(&b, "| :--- | :--- | :--- | ---: | :--- | :--- |\n")
		for _, app := range snap.Apps {
			ver := app.Client.Version
			if ver == "" {
				ver = "—"
			}
			capLabel := string(app.Client.Support)
			if capLabel == "" {
				capLabel = string(model.ClientDesconocido)
			}
			if app.Client.Confidence == model.ClientConfidenceMedia {
				capLabel += " (≈)"
			}
			fmt.Fprintf(&b, "| %s | %s | %s | %d | %s | %s |\n",
				escapeMD(app.AppName),
				escapeMD(ver),
				escapeMD(capLabel),
				app.DestinationCount,
				escapeMD(app.WorstVerdict.Label()),
				escapeMD(app.Action),
			)
		}
		fmt.Fprintf(&b, "\n")
	}

	fmt.Fprintf(&b, "## Destinos\n\n")
	if len(snap.Connections) == 0 {
		fmt.Fprintf(&b, "_Sin conexiones registradas en esta sesión._\n\n")
	} else {
		fmt.Fprintf(&b, "| Aplicación | Destino | Transporte | Protocolo | Grupo / KEX | Evidencia | Veredicto |\n")
		fmt.Fprintf(&b, "| :--- | :--- | :--- | :--- | :--- | :--- | :--- |\n")
		for _, c := range connectionsByAppRisk(snap) {
			f := exportFieldsFor(c)
			kex := f.kex
			if kex == "" {
				kex = "—"
			}
			proto := f.proto
			if proto == "" {
				proto = "—"
			}
			fmt.Fprintf(&b, "| %s | %s | %s | %s | %s | %s | %s |\n",
				escapeMD(f.app),
				escapeMD(f.dest),
				escapeMD(f.transport),
				escapeMD(proto),
				escapeMD(kex),
				escapeMD(string(f.evidence)),
				escapeMD(c.Verdict.Label()),
			)
		}
		fmt.Fprintf(&b, "\n")
	}

	fmt.Fprintf(&b, "## Limitaciones\n\n")
	fmt.Fprintf(&b, "- **Capacidad estimada vs. negociación observada:** por defecto pqc-monitor mide la capacidad del servidor mediante sondeo y estima la del cliente (`protegida` es **probable**). La negociación real solo se confirma (`observada`) cuando se activa la captura pasiva opcional (`--capture` o interruptor en la GUI), limitada en memoria a metadatos de handshake y a nombres y direcciones de respuestas DNS sin cifrar.\n")
	fmt.Fprintf(&b, "- **QUIC / HTTP/3 (UDP):** en macOS y Linux se descubren sockets UDP conectados hacia los puertos QUIC configurados; en Windows requieren la captura pasiva activa.\n")
	fmt.Fprintf(&b, "- **Sin elevación de privilegios:** la herramienta nunca pide privilegios de administrador; los procesos protegidos o de otros usuarios aparecen como `sin acceso`.\n")
	fmt.Fprintf(&b, "- **Nombres de host aproximados:** en macOS y Linux los nombres obtenidos por PTR o certificado son aproximados (`≈`); con captura activa, el SNI observado (`sni-observado`) y las respuestas DNS sin cifrar observadas (`dns-observado`) tienen confianza alta. Los nombres de dominios reservados (`.invalid`, `.test`, `.example`, `.localhost`, `.local`) se descartan.\n")
	fmt.Fprintf(&b, "- **Sondeos SSH:** cierran antes de autenticar, pero dejan entradas `[preauth]` en el log del servidor remoto.\n")

	return []byte(b.String())
}

// csvSafe neutralizes spreadsheet formula injection (CWE-1236): a cell starting with
// '=', '+', '-', '@', tab or carriage return is prefixed with an apostrophe so Excel,
// LibreOffice and Google Sheets display it as text instead of evaluating it.
func csvSafe(cell string) string {
	if cell == "" {
		return cell
	}
	switch cell[0] {
	case '=', '+', '-', '@', '\t', '\r':
		return "'" + cell
	}
	return cell
}

// mdEscaper backslash-escapes Markdown syntax that could turn values coming from the network
// or the OS (host names, banners, app names, error text) into links, images, code or HTML.
var mdEscaper = strings.NewReplacer(
	`\`, `\\`,
	"|", `\|`,
	"[", `\[`,
	"]", `\]`,
	"(", `\(`,
	")", `\)`,
	"<", `\<`,
	">", `\>`,
	"`", "\\`",
	"!", `\!`,
	"*", `\*`,
	"_", `\_`,
	"\r\n", " ",
	"\n", " ",
	"\r", " ",
)

func escapeMD(s string) string {
	return escapeControlChars(mdEscaper.Replace(s))
}

// escapeControlChars escapes ASCII control characters, C1 controls and Unicode bidi
// controls that survive Markdown escaping (for example ESC sequences from an SSH banner
// or a certificate subject) so viewing the report in a terminal is safe.
func escapeControlChars(s string) string {
	var b strings.Builder
	for _, r := range s {
		switch {
		case r < 0x20 || r == 0x7f || (r >= 0x80 && r <= 0x9f):
			fmt.Fprintf(&b, "\\u%04x", r)
		case (r >= 0x202a && r <= 0x202e) || (r >= 0x2066 && r <= 0x2069):
			fmt.Fprintf(&b, "\\u%04x", r)
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}
