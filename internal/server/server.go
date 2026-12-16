package server

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"strings"

	"pqc-monitor/internal/model"
	"pqc-monitor/internal/probe"
	"pqc-monitor/internal/store"
)

// Config configures the local HTTP server handler.
type Config struct {
	Store                 *store.Store
	Scheduler             *probe.Scheduler
	ProbeDestination      func(ctx context.Context, ip string, port uint16, transport, hostname string) (model.ProbeResult, bool, string, error)
	SetCapture            func(enabled bool) model.CaptureStatus
	CheckCaptureReadiness func() model.CapturePreflight
	ToolVersion           string
	Port                  int
	Token                 string
	StaticFS              fs.FS
}

type probeApplyTarget struct {
	IP        string `json:"ip"`
	Port      uint16 `json:"port"`
	Transport string `json:"transport"`
}

type probeRequest struct {
	Target    string            `json:"target"`
	Host      string            `json:"host"`
	Port      uint16            `json:"port"`
	Transport string            `json:"transport"`
	QUIC      bool              `json:"quic"`
	ApplyTo   *probeApplyTarget `json:"apply_to,omitempty"`
}

type probeResponse struct {
	model.ProbeResult
	Applied     *bool   `json:"applied,omitempty"`
	ApplyReason *string `json:"apply_reason,omitempty"`
}

type captureRequest struct {
	Enabled bool `json:"enabled"`
}

// NewHandler constructs the protected HTTP handler serving the GUI, REST API, SSE, and exports.
func NewHandler(cfg Config) http.Handler {
	mux := http.NewServeMux()

	mux.HandleFunc("GET /api/snapshot", func(w http.ResponseWriter, r *http.Request) {
		snap := cfg.Store.Snapshot()
		writeJSON(w, http.StatusOK, snap)
	})

	mux.HandleFunc("GET /api/events", func(w http.ResponseWriter, r *http.Request) {
		flusher, ok := w.(http.Flusher)
		if !ok {
			http.Error(w, "streaming unsupported", http.StatusInternalServerError)
			return
		}

		w.Header().Set("Content-Type", "text/event-stream; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Connection", "keep-alive")
		w.WriteHeader(http.StatusOK)

		_, _ = io.WriteString(w, ": connected\n\n")
		flusher.Flush()

		ch, unsub := cfg.Store.Subscribe()
		defer unsub()

		for {
			select {
			case <-r.Context().Done():
				return
			case snap, open := <-ch:
				if !open {
					return
				}
				payload, err := json.Marshal(snap)
				if err != nil {
					continue
				}
				_, _ = fmt.Fprintf(w, "event: snapshot\ndata: %s\n\n", payload)
				flusher.Flush()
			}
		}
	})

	mux.HandleFunc("POST /api/probe", func(w http.ResponseWriter, r *http.Request) {
		if cfg.Scheduler == nil {
			http.Error(w, "scheduler not configured", http.StatusServiceUnavailable)
			return
		}
		var req probeRequest
		dec := json.NewDecoder(io.LimitReader(r.Body, 4096))
		if err := dec.Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "cuerpo JSON inválido"})
			return
		}

		var host string
		var port uint16
		var err error
		if strings.TrimSpace(req.Target) != "" {
			host, port, err = probe.ParseHostPort(req.Target)
		} else if strings.TrimSpace(req.Host) != "" {
			host = strings.TrimSpace(req.Host)
			port = req.Port
			if port == 0 {
				port = 443
			}
		} else {
			err = fmt.Errorf("debe especificar 'target' o 'host'")
		}
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}

		transport := model.TransportTCP
		if req.QUIC || strings.EqualFold(strings.TrimSpace(req.Transport), model.TransportQUIC) {
			transport = model.TransportQUIC
		}

		if req.ApplyTo != nil {
			if cfg.ProbeDestination == nil {
				writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "prueba aplicada no configurada"})
				return
			}
			applyTransport := strings.TrimSpace(req.ApplyTo.Transport)
			if applyTransport == "" {
				applyTransport = transport
			}
			res, applied, reason, err := cfg.ProbeDestination(r.Context(), req.ApplyTo.IP, req.ApplyTo.Port, applyTransport, host)
			if err != nil {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
				return
			}
			writeJSON(w, http.StatusOK, probeResponse{
				ProbeResult: res,
				Applied:     &applied,
				ApplyReason: &reason,
			})
			return
		}

		res := cfg.Scheduler.ProbeManualWithTransport(r.Context(), host, port, transport)
		writeJSON(w, http.StatusOK, res)
	})

	mux.HandleFunc("POST /api/capture", func(w http.ResponseWriter, r *http.Request) {
		if cfg.SetCapture == nil {
			writeJSON(w, http.StatusServiceUnavailable, model.CaptureStatus{
				State:  model.CaptureStateNoDisponible,
				Reason: "control de captura no configurado",
			})
			return
		}
		var req captureRequest
		dec := json.NewDecoder(io.LimitReader(r.Body, 1024))
		if err := dec.Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "cuerpo JSON inválido"})
			return
		}
		st := cfg.SetCapture(req.Enabled)
		writeJSON(w, http.StatusOK, st)
	})

	mux.HandleFunc("GET /api/capture/preflight", func(w http.ResponseWriter, r *http.Request) {
		if cfg.CheckCaptureReadiness == nil {
			writeJSON(w, http.StatusServiceUnavailable, model.CapturePreflight{
				Ready:   false,
				Summary: "diagnóstico de captura no configurado",
			})
			return
		}
		res := cfg.CheckCaptureReadiness()
		writeJSON(w, http.StatusOK, res)
	})

	mux.HandleFunc("GET /api/export", func(w http.ResponseWriter, r *http.Request) {
		format := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("format")))
		snap := cfg.Store.Snapshot()

		switch format {
		case "json":
			data, err := ExportJSON(snap)
			if err != nil {
				http.Error(w, err.Error(), http.StatusInternalServerError)
				return
			}
			w.Header().Set("Content-Type", "application/json; charset=utf-8")
			w.Header().Set("Content-Disposition", `attachment; filename="pqc-monitor-report.json"`)
			_, _ = w.Write(data)

		case "csv":
			data, err := ExportCSV(snap)
			if err != nil {
				http.Error(w, err.Error(), http.StatusInternalServerError)
				return
			}
			w.Header().Set("Content-Type", "text/csv; charset=utf-8")
			w.Header().Set("Content-Disposition", `attachment; filename="pqc-monitor-connections.csv"`)
			_, _ = w.Write(data)

		case "md", "markdown":
			data := ExportMarkdown(snap)
			w.Header().Set("Content-Type", "text/markdown; charset=utf-8")
			w.Header().Set("Content-Disposition", `attachment; filename="pqc-monitor-report.md"`)
			_, _ = w.Write(data)

		case "cbom", "cdx", "cyclonedx":
			anon := isTruthy(r.URL.Query().Get("anonymize"))
			data, err := ExportCBOMWithOptions(snap, CBOMOptions{ToolVersion: cfg.ToolVersion, Anonymize: anon})
			if err != nil {
				http.Error(w, err.Error(), http.StatusInternalServerError)
				return
			}
			filename := "pqc-monitor-cbom.cdx.json"
			if anon {
				filename = "pqc-monitor-cbom-anonimo.cdx.json"
			}
			w.Header().Set("Content-Type", "application/vnd.cyclonedx+json; charset=utf-8")
			w.Header().Set("Content-Disposition", `attachment; filename="`+filename+`"`)
			_, _ = w.Write(data)

		default:
			writeJSON(w, http.StatusBadRequest, map[string]string{
				"error": "formato inválido: usa format=json, format=csv, format=md o format=cbom",
			})
		}
	})

	if cfg.StaticFS != nil {
		mux.Handle("/", http.FileServer(http.FS(cfg.StaticFS)))
	} else {
		mux.HandleFunc("GET /", func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			_, _ = io.WriteString(w, "<!doctype html><html lang=\"es\"><head><meta charset=\"utf-8\"><title>pqc-monitor</title></head><body><h1>pqc-monitor</h1><p>API local activa.</p></body></html>")
		})
	}

	return securityMiddleware(cfg.Port, cfg.Token, mux)
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	_ = enc.Encode(v)
}

// isTruthy interprets a query-string flag such as anonymize=1.
func isTruthy(v string) bool {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "1", "true", "yes", "si", "sí":
		return true
	}
	return false
}
