package web

import (
	"io/fs"
	"strings"
	"testing"
)

func TestStaticAssetsEmbeddedAndCSPCompliant(t *testing.T) {
	static := StaticFS()

	for _, name := range []string{"index.html", "styles.css", "app.js"} {
		data, err := fs.ReadFile(static, name)
		if err != nil {
			t.Fatalf("missing embedded asset %q: %v", name, err)
		}
		if len(data) == 0 {
			t.Fatalf("embedded asset %q is empty", name)
		}
	}

	htmlBytes, _ := fs.ReadFile(static, "index.html")
	html := string(htmlBytes)

	// CSP default-src 'self' forbids inline styles/scripts/event handlers.
	for _, forbidden := range []string{"<style", "style=", "onclick=", "onchange=", "onsubmit="} {
		if strings.Contains(strings.ToLower(html), forbidden) {
			t.Errorf("index.html contains CSP-violating %q", forbidden)
		}
	}

	// Verify integrated Help covers every required topic (monitor-ui spec).
	for _, required := range []string{
		"harvest now, decrypt later",
		"PQC híbrida",
		"estimaciones",
		"captura pasiva opcional",
		"QUIC",
		"Windows",
		"access_bpf",
		"setcap cap_net_raw+ep",
		"Npcap",
		"sin acceso",
		"[preauth]",
		"Posible downgrade",
		"Protegida (probable)",
		"Protegida (confirmada)",
		"Actualiza la app",
		"Servidor listo",
		"Sin PQC (proveedor)",
		"Protocolo obsoleto",
		"Sin cifrar",
		"Indeterminado",
	} {
		if !strings.Contains(html, required) {
			t.Errorf("index.html Help tab missing required topic %q", required)
		}
	}

	cssBytes, _ := fs.ReadFile(static, "styles.css")
	if !strings.Contains(string(cssBytes), "prefers-color-scheme: dark") {
		t.Errorf("styles.css missing dark mode media query")
	}
}
