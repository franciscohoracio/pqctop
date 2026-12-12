(() => {
  "use strict";

  const VERDICT_ORDER = [
    "sin-cifrar",
    "legacy",
    "actualiza-app",
    "sin-pqc-proveedor",
    "servidor-listo",
    "protegida",
    "indeterminado",
  ];

  const VERDICT_LABELS = {
    "protegida": "Protegida (probable)",
    "actualiza-app": "Actualiza la app",
    "servidor-listo": "Servidor listo",
    "sin-pqc-proveedor": "Sin PQC (proveedor)",
    "legacy": "Protocolo obsoleto",
    "sin-cifrar": "Sin cifrar",
    "indeterminado": "Indeterminado",
  };

  const NO_PQC_VERDICTS = new Set(["sin-pqc-proveedor", "legacy", "sin-cifrar"]);

  const state = {
    snapshot: { summary: {}, apps: [], connections: [] },
    activeTab: "apps",
    selectedAppKey: null,
    connSearch: "",
    connFilter: "all",
    probeHistory: [],
    sseConnectedOnce: false,
    sseDisconnected: false,
  };

  // Helpers
  function el(tag, className, text) {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined && text !== null) node.textContent = String(text);
    return node;
  }

  function clear(node) {
    while (node.firstChild) node.removeChild(node.firstChild);
  }

  function formatPercent(val) {
    const n = Number(val || 0);
    return Number.isInteger(n) ? `${n} %` : `${n.toFixed(1)} %`;
  }

  function formatTime(iso) {
    if (!iso) return "—";
    const d = new Date(iso);
    if (Number.isNaN(d.getTime())) return iso;
    return d.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit" });
  }

  function appKeyOf(app) {
    return app.executable || app.app_name || "";
  }

  function connAppKeyOf(conn) {
    return conn.executable || (conn.client && conn.client.app_name) || conn.app_name || "";
  }

  function verdictLabel(v) {
    return VERDICT_LABELS[v] || v || "Indeterminado";
  }

  function isPendingConn(conn) {
    return !conn.probe || Boolean(conn.probe.pending);
  }

  function needsManualHostname(conn) {
    if (!conn.probe || conn.probe.pending) return false;
    if (conn.probe.sni_required) return true;
    return conn.probe.server_state === "desconocido" && !conn.hostname;
  }

  function makeVerdictBadge(connOrVerdict, pending) {
    if (pending) {
      return el("span", "badge badge-pending", "Pendiente…");
    }
    const v = typeof connOrVerdict === "string" ? connOrVerdict : connOrVerdict.verdict;
    return el("span", `badge badge-${v || "indeterminado"}`, verdictLabel(v));
  }

  function makeClientChip(client) {
    const c = client || { support: "desconocido", source: "sin datos" };
    const support = c.support || "desconocido";
    const chip = el("span", "chip");

    const tooltipParts = [];
    if (c.source) tooltipParts.push(`Fuente: ${c.source}`);
    if (c.confidence) tooltipParts.push(`Confianza: ${c.confidence}`);
    if (c.algorithm) tooltipParts.push(`Algoritmo: ${c.algorithm}`);
    if (c.min_version) tooltipParts.push(`Versión mínima PQC: ${c.min_version}`);
    if (tooltipParts.length > 0) {
      chip.title = tooltipParts.join(" · ");
    }

    chip.appendChild(document.createTextNode(support));
    if (c.confidence === "media") {
      const approx = el("span", "approx-mark", " ≈");
      approx.title = "Confianza media (p. ej. versión del compilador Go; no verifica restricciones de CurvePreferences)";
      chip.appendChild(approx);
    }
    return chip;
  }

  function makeDestinationNode(conn) {
    const wrap = el("div");
    const hostLine = el("div", "mono");

    if (conn.hostname) {
      hostLine.appendChild(document.createTextNode(`${conn.hostname}:${conn.remote_port}`));
      if (conn.name_confidence === "aproximada") {
        const mark = el("span", "approx-mark", " ≈");
        mark.title = `Nombre aproximado (fuente: ${conn.name_source || "desconocida"})`;
        hostLine.appendChild(mark);
      }
      wrap.appendChild(hostLine);
      wrap.appendChild(el("div", "muted mono", conn.remote_ip));
    } else {
      hostLine.textContent = `${conn.remote_ip}:${conn.remote_port}`;
      wrap.appendChild(hostLine);
    }
    return wrap;
  }

  function makeManualProbeButton(conn) {
    const btn = el("button", "btn btn-secondary btn-small", "Probar con hostname…");
    btn.type = "button";
    btn.addEventListener("click", (ev) => {
      ev.stopPropagation();
      openManualProbePrefill(conn);
    });
    return btn;
  }

  function openManualProbePrefill(conn) {
    switchTab("probe");
    const input = document.getElementById("probe-input");
    const hint = document.getElementById("probe-hint");
    const portSuffix = conn.remote_port && conn.remote_port !== 443 ? `:${conn.remote_port}` : "";
    input.value = conn.hostname ? `${conn.hostname}${portSuffix}` : `${conn.remote_ip}${portSuffix}`;
    hint.textContent = `Destino ${conn.remote_ip}:${conn.remote_port} quedó desconocido sin SNI. Reemplaza la IP por el hostname del servicio y pulsa Probar.`;
    hint.classList.remove("hidden");
    input.focus();
    input.select();
  }

  function formatKEX(probe) {
    if (!probe || probe.pending) return "Pendiente…";
    if (probe.protocol === "tls") {
      if (probe.curve_name) {
        const hex = probe.curve_id ? ` (0x${probe.curve_id.toString(16).padStart(4, "0")})` : "";
        return `${probe.curve_name}${hex}`;
      }
      return probe.cipher_suite || probe.tls_version_name || "—";
    }
    if (probe.protocol === "ssh") {
      const list = probe.ssh_kex_algorithms || [];
      return list.length > 0 ? list[0] : "—";
    }
    if (probe.protocol === "plaintext") return "Sin cifrado";
    return "—";
  }

  function formatCertOrBanner(probe) {
    if (!probe || probe.pending) return "—";
    if (probe.protocol === "tls" && probe.certificate) {
      const c = probe.certificate;
      const validity = c.valid ? "válido" : "no válido";
      const bits = c.key_size ? ` ${c.key_size}b` : "";
      return `${c.key_algorithm || "Cert"}${bits} · ${c.issuer || "?"} (${validity})`;
    }
    if (probe.protocol === "ssh" && probe.ssh_banner) {
      return probe.ssh_banner;
    }
    if (probe.error) return probe.error;
    return probe.reason || "—";
  }

  // Rendering: Summary cards
  function renderSummary() {
    const s = state.snapshot.summary || {};
    document.getElementById("metric-apps-seen").textContent = String(s.apps_seen || 0);
    document.getElementById("metric-total-conns").textContent = `${s.total_connections || 0} conexiones`;
    document.getElementById("metric-protected-pct").textContent = formatPercent(s.protected_percent);
    document.getElementById("metric-protected-count").textContent =
      `${s.protected_connections || 0}/${s.total_connections || 0} con veredicto protegida`;
    document.getElementById("metric-apps-update").textContent = String(s.apps_to_update || 0);
    document.getElementById("metric-without-pqc").textContent = String(s.destinations_without_pqc || 0);
    document.getElementById("metric-coverage-pct").textContent = formatPercent(s.coverage_percent);
    document.getElementById("metric-indeterminate-count").textContent =
      `${s.indeterminate_connections || 0} indeterminadas`;
  }

  // Rendering: Apps tab
  function makeVerdictBar(counts, total) {
    const bar = el("div", "verdict-bar");
    const safeTotal = total || 1;
    const summaryParts = [];
    for (const v of VERDICT_ORDER) {
      const count = (counts && counts[v]) || 0;
      if (count <= 0) continue;
      const weight = Math.max(1, Math.min(10, Math.round((count / safeTotal) * 10)));
      const seg = el("span", `bar-seg-${v} grow-${weight}`);
      seg.title = `${verdictLabel(v)}: ${count}`;
      bar.appendChild(seg);
      summaryParts.push(`${verdictLabel(v)}: ${count}`);
    }
    bar.title = summaryParts.join(" · ");
    return bar;
  }

  function renderApps() {
    const tbody = document.getElementById("apps-tbody");
    clear(tbody);

    const apps = state.snapshot.apps || [];
    if (apps.length === 0) {
      const tr = el("tr");
      const td = el("td", "empty-cell", "Esperando conexiones TCP activas…");
      td.colSpan = 7;
      tr.appendChild(td);
      tbody.appendChild(tr);
      renderAppDetail();
      return;
    }

    for (const app of apps) {
      const key = appKeyOf(app);
      const tr = el("tr", "clickable");
      if (state.selectedAppKey === key) tr.classList.add("selected");

      tr.addEventListener("click", () => {
        state.selectedAppKey = state.selectedAppKey === key ? null : key;
        renderApps();
      });

      const tdApp = el("td");
      tdApp.appendChild(el("strong", "", app.app_name || "sin acceso"));
      if (app.executable) {
        tdApp.appendChild(el("div", "muted mono", app.executable));
      }
      tr.appendChild(tdApp);

      const ver = (app.client && app.client.version) || "—";
      tr.appendChild(el("td", "mono", ver));

      const tdClient = el("td");
      tdClient.appendChild(makeClientChip(app.client));
      tr.appendChild(tdClient);

      tr.appendChild(el("td", "mono", String(app.destination_count || 0)));

      const tdBar = el("td");
      tdBar.appendChild(makeVerdictBar(app.verdict_counts, app.destination_count));
      tr.appendChild(tdBar);

      const tdVerdict = el("td");
      tdVerdict.appendChild(makeVerdictBadge(app.worst_verdict, false));
      tr.appendChild(tdVerdict);

      tr.appendChild(el("td", "", app.action || "—"));
      tbody.appendChild(tr);
    }

    renderAppDetail();
  }

  function renderAppDetail() {
    const layout = document.querySelector(".apps-layout");
    const drawer = document.getElementById("app-detail");
    const list = document.getElementById("detail-list");
    clear(list);

    if (!state.selectedAppKey) {
      drawer.classList.add("hidden");
      layout.classList.remove("with-detail");
      return;
    }

    const apps = state.snapshot.apps || [];
    const app = apps.find((a) => appKeyOf(a) === state.selectedAppKey);
    if (!app) {
      state.selectedAppKey = null;
      drawer.classList.add("hidden");
      layout.classList.remove("with-detail");
      return;
    }

    drawer.classList.remove("hidden");
    layout.classList.add("with-detail");

    document.getElementById("detail-title").textContent = app.app_name || "Aplicación";
    const metaParts = [];
    if (app.client && app.client.version) metaParts.push(`v${app.client.version}`);
    if (app.client && app.client.source) metaParts.push(`Fuente cliente: ${app.client.source}`);
    if (app.executable) metaParts.push(app.executable);
    document.getElementById("detail-meta").textContent = metaParts.join(" · ");

    const conns = (state.snapshot.connections || []).filter((c) => {
      if (app.executable && c.executable) return c.executable === app.executable;
      return connAppKeyOf(c) === state.selectedAppKey || c.app_name === app.app_name;
    });

    if (conns.length === 0) {
      list.appendChild(el("p", "empty-cell", "Sin destinos registrados."));
      return;
    }

    for (const c of conns) {
      const card = el("div", "dest-card");
      const top = el("div", "dest-card-top");
      top.appendChild(makeDestinationNode(c));
      top.appendChild(makeVerdictBadge(c, isPendingConn(c)));
      card.appendChild(top);

      const proto = c.probe && c.probe.protocol ? c.probe.protocol.toUpperCase() : "—";
      const tlsVer = c.probe && c.probe.tls_version_name ? ` (${c.probe.tls_version_name})` : "";
      card.appendChild(el("div", "dest-kv", `Protocolo: ${proto}${tlsVer} · KEX/Grupo: ${formatKEX(c.probe)}`));
      card.appendChild(el("div", "dest-kv", `Certificado/Banner: ${formatCertOrBanner(c.probe)}`));

      const nameInfo = c.hostname
        ? `${c.hostname} (${c.name_source || "dns"}, ${c.name_confidence || "alta"})`
        : "Solo IP";
      card.appendChild(el("div", "dest-kv", `Nombre: ${nameInfo}`));
      card.appendChild(
        el(
          "div",
          "dest-kv",
          `Visto: ${formatTime(c.first_seen)} → ${formatTime(c.last_seen)} (${c.active ? "activa" : "inactiva"})`
        )
      );
      if (c.action || c.verdict_reason) {
        card.appendChild(el("div", "dest-kv", c.action || c.verdict_reason));
      }

      if (needsManualHostname(c)) {
        const actions = el("div");
        actions.appendChild(makeManualProbeButton(c));
        card.appendChild(actions);
      }

      list.appendChild(card);
    }
  }

  // Rendering: Connections tab
  function matchesFilter(conn) {
    const f = state.connFilter;
    if (f === "no-pqc" && !NO_PQC_VERDICTS.has(conn.verdict)) return false;
    if (f === "protected" && conn.verdict !== "protegida") return false;
    if (f === "update" && conn.verdict !== "actualiza-app") return false;

    const q = state.connSearch.trim().toLowerCase();
    if (!q) return true;
    const haystack = [
      conn.app_name,
      conn.client && conn.client.app_name,
      conn.hostname,
      conn.remote_ip,
      String(conn.remote_port),
    ]
      .filter(Boolean)
      .join(" ")
      .toLowerCase();
    return haystack.includes(q);
  }

  function renderConnections() {
    const tbody = document.getElementById("connections-tbody");
    clear(tbody);

    const all = state.snapshot.connections || [];
    const filtered = all.filter(matchesFilter);

    if (filtered.length === 0) {
      const tr = el("tr");
      const td = el(
        "td",
        "empty-cell",
        all.length === 0 ? "Sin conexiones observadas aún." : "Ninguna conexión coincide con el filtro."
      );
      td.colSpan = 9;
      tr.appendChild(td);
      tbody.appendChild(tr);
      return;
    }

    for (const c of filtered) {
      const tr = el("tr");
      const appDisplay = (c.client && c.client.app_name) || c.app_name || "sin acceso";

      const tdApp = el("td");
      tdApp.appendChild(el("div", "", appDisplay));
      tdApp.appendChild(el("div", "muted mono", `PID ${c.pid}`));
      tr.appendChild(tdApp);

      const tdDest = el("td");
      tdDest.appendChild(makeDestinationNode(c));
      if (needsManualHostname(c)) {
        tdDest.appendChild(makeManualProbeButton(c));
      }
      tr.appendChild(tdDest);

      const proto = c.probe && c.probe.protocol ? c.probe.protocol.toUpperCase() : "—";
      tr.appendChild(el("td", "mono", proto));
      tr.appendChild(el("td", "mono", formatKEX(c.probe)));
      tr.appendChild(el("td", "muted", formatCertOrBanner(c.probe)));

      const serverState = isPendingConn(c) ? "pendiente" : (c.probe && c.probe.server_state) || "desconocido";
      tr.appendChild(el("td", "mono", serverState));

      const tdClient = el("td");
      tdClient.appendChild(makeClientChip(c.client));
      tr.appendChild(tdClient);

      const tdVerdict = el("td");
      tdVerdict.appendChild(makeVerdictBadge(c, isPendingConn(c)));
      tr.appendChild(tdVerdict);

      tr.appendChild(el("td", "muted", c.active ? "Activa" : "Inactiva"));
      tbody.appendChild(tr);
    }
  }

  // Rendering: Manual probe tab
  function renderProbeResult(res) {
    const box = document.getElementById("probe-result");
    clear(box);
    box.classList.remove("hidden");

    const top = el("div", "dest-card-top");
    top.appendChild(el("strong", "mono", `${res.host}:${res.port}`));
    const stateBadge = el("span", `badge badge-${serverStateToBadge(res.server_state)}`, `Servidor: ${res.server_state || "desconocido"}`);
    top.appendChild(stateBadge);
    box.appendChild(top);

    const dl = el("dl", "probe-dl");
    const addRow = (k, v) => {
      if (v === undefined || v === null || v === "") return;
      dl.appendChild(el("dt", "", k));
      dl.appendChild(el("dd", "mono", v));
    };

    addRow("Protocolo", (res.protocol || "").toUpperCase());
    if (res.error) addRow("Error", res.error);
    if (res.reason) addRow("Motivo", res.reason);

    if (res.protocol === "tls") {
      addRow("Versión TLS", res.tls_version_name);
      if (res.curve_name) {
        const hex = res.curve_id ? ` (0x${res.curve_id.toString(16).padStart(4, "0")})` : "";
        addRow("Grupo KEX", `${res.curve_name}${hex}`);
      }
      addRow("Suite", res.cipher_suite);
      if (res.certificate) {
        const c = res.certificate;
        addRow("Certificado", `${c.subject || "—"} (${c.key_algorithm} ${c.key_size} bits, ${c.signature_algorithm})`);
        addRow("Emisor", c.issuer);
        addRow("Vence", c.not_after);
        addRow("Validez", c.valid ? "Válido frente a raíces del sistema" : `No válido (${c.verify_error || "error"})`);
      }
    }

    if (res.protocol === "ssh") {
      addRow("Banner SSH", res.ssh_banner);
      if (res.ssh_kex_algorithms && res.ssh_kex_algorithms.length > 0) {
        addRow("Algoritmos KEX", res.ssh_kex_algorithms.join(", "));
      }
      if (res.ssh_host_key_algorithms && res.ssh_host_key_algorithms.length > 0) {
        addRow("Claves de host", res.ssh_host_key_algorithms.join(", "));
      }
    }

    box.appendChild(dl);
  }

  function serverStateToBadge(s) {
    switch (s) {
      case "pqc":
        return "protegida";
      case "clasico":
        return "sin-pqc-proveedor";
      case "legacy":
        return "legacy";
      case "texto-claro":
        return "sin-cifrar";
      default:
        return "indeterminado";
    }
  }

  function renderProbeHistory() {
    const list = document.getElementById("probe-history");
    const counter = document.getElementById("probe-history-count");
    clear(list);
    counter.textContent = `${state.probeHistory.length} ${state.probeHistory.length === 1 ? "prueba" : "pruebas"}`;

    if (state.probeHistory.length === 0) {
      list.appendChild(el("p", "empty-cell", "Aún no has ejecutado pruebas manuales en esta sesión."));
      return;
    }

    for (const item of state.probeHistory) {
      const btn = el("button", "history-item");
      btn.type = "button";
      const left = el("div");
      left.appendChild(el("div", "mono", `${item.host}:${item.port}`));
      left.appendChild(el("div", "muted", `${formatKEX(item)} · ${formatTime(item.probed_at)}`));
      btn.appendChild(left);
      btn.appendChild(el("span", `badge badge-${serverStateToBadge(item.server_state)}`, item.server_state || "desconocido"));
      btn.addEventListener("click", () => renderProbeResult(item));
      list.appendChild(btn);
    }
  }

  function renderAll() {
    renderSummary();
    renderApps();
    renderConnections();
  }

  // Tabs
  function switchTab(tabName) {
    state.activeTab = tabName;
    document.querySelectorAll(".tab").forEach((btn) => {
      const active = btn.dataset.tab === tabName;
      btn.classList.toggle("active", active);
      btn.setAttribute("aria-selected", active ? "true" : "false");
    });
    document.querySelectorAll(".tab-panel").forEach((panel) => {
      const active = panel.id === `panel-${tabName}`;
      panel.classList.toggle("active", active);
      panel.hidden = !active;
    });
  }

  // Mode detection: Wails desktop bindings vs optional --web HTTP/SSE server
  function isDesktopMode() {
    return Boolean(window.go && window.go.main && window.go.main.DesktopApp);
  }

  // Networking: Snapshot + live updates (Wails EventsOn in desktop mode, SSE in --web mode)
  async function loadSnapshot() {
    try {
      if (isDesktopMode()) {
        const snap = await window.go.main.DesktopApp.GetSnapshot();
        if (snap) {
          state.snapshot = snap;
          renderAll();
        }
        return;
      }
      const resp = await fetch("/api/snapshot", { credentials: "same-origin" });
      if (!resp.ok) return;
      state.snapshot = await resp.json();
      renderAll();
    } catch (_) {
      // Live updates will retry / push next snapshot.
    }
  }

  function setSSEStatus(live, label) {
    const pill = document.getElementById("sse-status");
    pill.textContent = label;
    pill.classList.toggle("status-live", live);
    pill.classList.toggle("status-connecting", !live);
  }

  function flashStatus(label) {
    setSSEStatus(true, label);
    window.setTimeout(() => {
      setSSEStatus(true, "En vivo");
    }, 2500);
  }

  function connectLive() {
    if (isDesktopMode() && window.runtime && typeof window.runtime.EventsOn === "function") {
      setSSEStatus(true, "En vivo");
      window.runtime.EventsOn("snapshot", (snap) => {
        if (snap) {
          state.snapshot = snap;
          renderAll();
        }
      });
      return;
    }

    const es = new EventSource("/api/events");

    es.onopen = () => {
      const wasReconnect = state.sseConnectedOnce && state.sseDisconnected;
      state.sseConnectedOnce = true;
      state.sseDisconnected = false;
      setSSEStatus(true, "En vivo");
      if (wasReconnect) {
        loadSnapshot();
      }
    };

    es.addEventListener("snapshot", (ev) => {
      try {
        state.snapshot = JSON.parse(ev.data);
        renderAll();
      } catch (_) {
        // Ignore malformed event.
      }
    });

    es.onerror = () => {
      state.sseDisconnected = true;
      setSSEStatus(false, "Reconectando…");
    };
  }

  // Wire UI events
  function initEvents() {
    document.querySelectorAll(".tab").forEach((btn) => {
      btn.addEventListener("click", () => switchTab(btn.dataset.tab));
    });

    document.getElementById("detail-close").addEventListener("click", () => {
      state.selectedAppKey = null;
      renderApps();
    });

    document.getElementById("conn-search").addEventListener("input", (ev) => {
      state.connSearch = ev.target.value;
      renderConnections();
    });

    document.querySelectorAll(".filter-pill").forEach((btn) => {
      btn.addEventListener("click", () => {
        state.connFilter = btn.dataset.filter;
        document.querySelectorAll(".filter-pill").forEach((b) => {
          b.classList.toggle("active", b === btn);
        });
        renderConnections();
      });
    });

    document.querySelectorAll("[data-export]").forEach((btn) => {
      btn.addEventListener("click", async () => {
        const format = btn.dataset.export;
        if (isDesktopMode()) {
          try {
            const savedPath = await window.go.main.DesktopApp.SaveExport(format);
            if (savedPath) {
              flashStatus("Exportado ✓");
            }
          } catch (_) {
            flashStatus("Error al exportar");
          }
          return;
        }
        window.location.href = `/api/export?format=${encodeURIComponent(format)}`;
      });
    });

    document.getElementById("probe-form").addEventListener("submit", async (ev) => {
      ev.preventDefault();
      const input = document.getElementById("probe-input");
      const submitBtn = document.getElementById("probe-submit");
      const target = input.value.trim();
      if (!target) return;

      submitBtn.disabled = true;
      submitBtn.textContent = "Sondeando…";
      try {
        if (isDesktopMode()) {
          const data = await window.go.main.DesktopApp.ProbeHost(target);
          renderProbeResult(data);
          state.probeHistory.unshift(data);
          renderProbeHistory();
          return;
        }
        const resp = await fetch("/api/probe", {
          method: "POST",
          credentials: "same-origin",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ target }),
        });
        const data = await resp.json();
        if (!resp.ok) {
          renderProbeResult({
            host: target,
            port: 0,
            server_state: "desconocido",
            error: data.error || `HTTP ${resp.status}`,
          });
        } else {
          renderProbeResult(data);
          state.probeHistory.unshift(data);
          renderProbeHistory();
        }
      } catch (err) {
        renderProbeResult({
          host: target,
          port: 0,
          server_state: "desconocido",
          error: String(err),
        });
      } finally {
        submitBtn.disabled = false;
        submitBtn.textContent = "Probar";
      }
    });
  }

  // Bootstrap
  initEvents();
  loadSnapshot();
  connectLive();
})();
