package server

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"net"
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

// ExportCSV renders one row per connection with the exact columns required by monitor-ui spec:
// app, pid, destino, protocolo, kex_o_grupo, certificado, estado_servidor, capacidad_cliente, veredicto.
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
	}
	if err := cw.Write(header); err != nil {
		return nil, err
	}

	for _, c := range snap.Connections {
		app := c.AppName
		if c.Client.AppName != "" {
			app = c.Client.AppName
		}

		host := c.RemoteIP
		if c.Hostname != "" {
			host = c.Hostname
		}
		dest := net.JoinHostPort(host, strconv.Itoa(int(c.RemotePort)))

		var proto, kex, cert, serverState string
		if c.Probe != nil {
			proto = c.Probe.Protocol
			serverState = string(c.Probe.ServerState)
			switch c.Probe.Protocol {
			case "tls":
				if c.Probe.CurveName != "" {
					kex = c.Probe.CurveName
				} else {
					kex = c.Probe.CipherSuite
				}
				if c.Probe.Certificate != nil {
					validity := "no válido"
					if c.Probe.Certificate.Valid {
						validity = "válido"
					}
					cert = fmt.Sprintf("%s %d (%s)", c.Probe.Certificate.KeyAlgorithm, c.Probe.Certificate.KeySize, validity)
				}
			case "ssh":
				if len(c.Probe.SSHKEXAlgorithms) > 0 {
					kex = c.Probe.SSHKEXAlgorithms[0]
				}
				cert = c.Probe.SSHBanner
			}
		}

		clientCap := string(c.Client.Support)
		if c.Client.Version != "" {
			clientCap = fmt.Sprintf("%s (%s)", c.Client.Support, c.Client.Version)
		}

		row := []string{
			app,
			strconv.FormatInt(int64(c.PID), 10),
			dest,
			proto,
			kex,
			cert,
			serverState,
			clientCap,
			string(c.Verdict),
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

// ExportMarkdown renders a readable report with summary cards, risk-ordered apps with
// recommended actions, and the honest limitations section.
func ExportMarkdown(snap model.Snapshot) []byte {
	var b strings.Builder

	fmt.Fprintf(&b, "# Reporte pqc-monitor\n\n")
	fmt.Fprintf(&b, "Generado: %s\n\n", snap.GeneratedAt.UTC().Format(time.RFC3339))

	fmt.Fprintf(&b, "## Resumen\n\n")
	fmt.Fprintf(&b, "- **Apps vistas:** %d\n", snap.Summary.AppsSeen)
	fmt.Fprintf(&b, "- **Conexiones protegidas (probable):** %.1f%% (%d/%d)\n",
		snap.Summary.ProtectedPercent, snap.Summary.ProtectedConnections, snap.Summary.TotalConnections)
	fmt.Fprintf(&b, "- **Apps por actualizar:** %d\n", snap.Summary.AppsToUpdate)
	fmt.Fprintf(&b, "- **Destinos sin PQC:** %d\n", snap.Summary.DestinationsWithoutPQC)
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

	fmt.Fprintf(&b, "## Limitaciones\n\n")
	fmt.Fprintf(&b, "- **Capacidad medida vs. negociación observada:** pqc-monitor mide la capacidad del servidor mediante un sondeo independiente y estima la capacidad del cliente; no captura paquetes ni observa la negociación real. El veredicto `protegida` indica siempre protección **probable**, no confirmada.\n")
	fmt.Fprintf(&b, "- **Sin soporte de QUIC / HTTP/3 (UDP):** solo se inspeccionan conexiones TCP.\n")
	fmt.Fprintf(&b, "- **Sin privilegios de administrador:** los procesos protegidos o de otros usuarios aparecen como `sin acceso`.\n")
	fmt.Fprintf(&b, "- **Nombres de host aproximados:** en macOS y Linux los nombres obtenidos por PTR o certificado son aproximados (`≈`).\n")
	fmt.Fprintf(&b, "- **Sondeos SSH:** cierran antes de autenticar, pero dejan entradas `[preauth]` en el log del servidor remoto.\n")

	return []byte(b.String())
}

func escapeMD(s string) string {
	s = strings.ReplaceAll(s, "|", `\|`)
	s = strings.ReplaceAll(s, "\n", " ")
	return s
}
