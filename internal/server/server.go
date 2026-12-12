package server

import (
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"strings"

	"pqc-monitor/internal/probe"
	"pqc-monitor/internal/store"
)

// Config configures the local HTTP server handler.
type Config struct {
	Store     *store.Store
	Scheduler *probe.Scheduler
	Port      int
	Token     string
	StaticFS  fs.FS
}

type probeRequest struct {
	Target string `json:"target"`
	Host   string `json:"host"`
	Port   uint16 `json:"port"`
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
		w.Header().Set("Cache-Control", "no-cache")
		w.Header().Set("Connection", "keep-alive")
		w.WriteHeader(http.StatusOK)

		// Send an initial comment and flush so clients immediately know the SSE stream is open.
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

		res := cfg.Scheduler.ProbeManual(r.Context(), host, port)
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

		default:
			writeJSON(w, http.StatusBadRequest, map[string]string{
				"error": "formato inválido: usa format=json, format=csv o format=md",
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
