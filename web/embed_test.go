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
		"ChmodBPF",
		"Reiniciar la aplicación",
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
	css := string(cssBytes)
	if !strings.Contains(css, "prefers-color-scheme: dark") {
		t.Errorf("styles.css missing dark mode media query")
	}

	jsBytes, _ := fs.ReadFile(static, "app.js")
	js := string(jsBytes)

	// Verify app icons, system component grouping, and detail path copy elements exist and stay CSP-compliant.
	for _, requiredHTML := range []string{
		`data-export="cbom-anon"`,
		"CBOM anónimo",
		"apps-table",
		"detail-icon",
		"detail-sys-tag",
		"detail-path-box",
		"detail-path",
		"detail-copy-path",
		`id="apps-search"`,
		`data-app-filter="update"`,
		`data-app-filter="user"`,
		`data-sort="name"`,
		`data-card-action="conn-indeterminate"`,
		`data-filter="indeterminate"`,
		`id="provenance-line"`,
		`id="export-toggle"`,
		`id="export-menu"`,
		`id="probe-apply-notice"`,
		`id="detail-findings"`,
		"Exportar",
		// Help topics added by improve-actionability-and-clarity.
		"Apps por actualizar",
		"falta-nombre",
		"no-auditado",
		"Nombre indicado por el usuario",
		"Electron 34",
		"compilada con Go 1.24",
	} {
		if !strings.Contains(html, requiredHTML) {
			t.Errorf("index.html missing required element/class %q", requiredHTML)
		}
	}

	for _, requiredCSS := range []string{
		".app-icon",
		".app-avatar-0",
		".app-avatar-7",
		".app-identity",
		".app-name",
		".sys-tag",
		".group-divider-row",
		".group-toggle",
		".detail-path-box",
		".preflight-list",
		".preflight-item",
		".remediation-cmd-box",
		".card-button",
		".export-menu",
		".sort-btn",
		".dest-group",
		".detail-findings",
		".provenance-line",
		".probe-apply-notice",
		".cert-expiry-warning",
		".cert-expiry-expired",
		".name-source-tag",
	} {
		if !strings.Contains(css, requiredCSS) {
			t.Errorf("styles.css missing required selector %q", requiredCSS)
		}
	}

	for _, requiredJS := range []string{
		"format=cbom&anonymize=1",
		"makeAppIcon",
		"Componentes del sistema",
		"systemAppsCollapsed",
		"detail-copy-path",
		"Copiado ✓",
		"CheckCaptureReadiness",
		"/api/capture/preflight",
		"Verificar de nuevo",
		// Desktop mode opens external links (Npcap download, Help) in the system browser.
		"runtime.BrowserOpenURL",
		"openExternalLinksInSystemBrowser",
		// Live-update state, apps search/sort/filter, grouped detail, manual apply and export menu.
		"captureFocusScroll",
		"expandedDestGroups",
		"indeterminate_by_cause",
		"OWNER_GROUPS",
		"Cancelar asociación",
		"ProbeDestination",
		"apply_to",
		"exportMenuOpen",
		"cert-expiry-warning",
		"source_url",
	} {
		if !strings.Contains(js, requiredJS) {
			t.Errorf("app.js missing required feature marker %q", requiredJS)
		}
	}

	// Ensure app.js stays compliant with CSP default-src 'self' (no data: image URIs or inline style attributes).
	for _, forbiddenJS := range []string{"data:image/", "setAttribute(\"style\"", "setAttribute('style'"} {
		if strings.Contains(js, forbiddenJS) {
			t.Errorf("app.js contains CSP-violating %q", forbiddenJS)
		}
	}
}
