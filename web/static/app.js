(() => {
  "use strict";

  const VERDICT_ORDER = [
    "sin-cifrar",
    "posible-downgrade",
    "legacy",
    "actualiza-app",
    "sin-pqc-proveedor",
    "servidor-listo",
    "protegida",
    "indeterminado",
  ];

  const VERDICT_LABELS = {
    "protegida": "Protegida (probable)",
    "posible-downgrade": "Posible downgrade",
    "actualiza-app": "Actualiza la app",
    "servidor-listo": "Servidor listo",
    "sin-pqc-proveedor": "Sin PQC (proveedor)",
    "legacy": "Protocolo obsoleto",
    "sin-cifrar": "Sin cifrar",
    "indeterminado": "Indeterminado",
  };

  const NO_PQC_VERDICTS = new Set(["sin-pqc-proveedor", "legacy", "sin-cifrar"]);

  const state = {
    snapshot: { capture: { state: "desactivada" }, summary: {}, apps: [], connections: [] },
    captureStatus: { state: "desactivada" },
    captureConsentGiven: false,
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

  function verdictLabel(v, evidence) {
    if (v === "protegida" && evidence === "observada") {
      return "Protegida (confirmada)";
    }
    return VERDICT_LABELS[v] || v || "Indeterminado";
  }

  function isPendingConn(conn) {
    if (conn.evidence === "observada") return false;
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
    const isObj = typeof connOrVerdict === "object" && connOrVerdict !== null;
    const v = isObj ? connOrVerdict.verdict : connOrVerdict;
    const ev = isObj ? connOrVerdict.evidence : "";
    const label = (isObj && connOrVerdict.verdict_label) || verdictLabel(v, ev);

    const wrap = el("span");
    wrap.appendChild(el("span", `badge badge-${v || "indeterminado"}`, label));
    if (ev === "observada") {
      const tag = el("span", "evidence-tag", "observado");
      tag.title = "Veredicto basado en negociación de handshake observada en vivo";
      wrap.appendChild(tag);
    }
    return wrap;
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
    if (c.confidence === "observada") {
      const obsMark = el("span", "evidence-tag", "obs");
      obsMark.title = c.source || "Capacidad observada en handshakes reales";
      chip.appendChild(obsMark);
    } else if (c.confidence === "media") {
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
      if (conn.ech_front) {
        const ech = el("span", "ech-tag", "ECH");
        ech.title = "Encrypted Client Hello: nombre del frontal ECH externo, no el nombre interno del servicio";
        hostLine.appendChild(ech);
      } else if (conn.name_confidence === "aproximada") {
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

  function makeTransportBadge(transport) {
    const tr = (transport || "tcp").toLowerCase();
    const cls = tr === "quic" ? "transport-pill transport-quic" : "transport-pill";
    return el("span", cls, tr);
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
    const quicCb = document.getElementById("probe-quic");
    const hint = document.getElementById("probe-hint");
    const portSuffix = conn.remote_port && conn.remote_port !== 443 ? `:${conn.remote_port}` : "";
    input.value = conn.hostname ? `${conn.hostname}${portSuffix}` : `${conn.remote_ip}${portSuffix}`;
    quicCb.checked = (conn.transport || "").toLowerCase() === "quic";
    hint.textContent = `Destino ${conn.remote_ip}:${conn.remote_port} quedó desconocido sin SNI. Reemplaza la IP por el hostname del servicio y pulsa Probar.`;
    hint.classList.remove("hidden");
    input.focus();
    input.select();
  }

  function formatKEX(probe, obs) {
    if (obs && !obs.partial) {
      if (obs.selected_group) {
        const hex = obs.selected_group_id ? ` (0x${obs.selected_group_id.toString(16).padStart(4, "0")})` : "";
        return `${obs.selected_group}${hex}`;
      }
      if (obs.selected_kex) return obs.selected_kex;
    }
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

  function formatCertOrBanner(probe, obs) {
    if (probe && !probe.pending) {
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
      if (probe.reason) return probe.reason;
    }
    if (obs && obs.ssh_banner) return obs.ssh_banner;
    return "—";
  }

  // Rendering: Capture control & status
  function renderCaptureStatus() {
    const st = state.captureStatus || { state: "desactivada" };
    const pill = document.getElementById("capture-status");
    const btn = document.getElementById("capture-toggle");
    const banner = document.getElementById("capture-banner");

    pill.classList.remove("status-capture-off", "status-capture-on", "status-capture-unavail");

    if (st.state === "activa") {
      const ifaces = Array.isArray(st.interfaces) && st.interfaces.length > 0
        ? ` (${st.interfaces.join(", ")})`
        : "";
      pill.textContent = `Captura: activa${ifaces}`;
      pill.classList.add("status-capture-on");
      btn.textContent = "Desactivar captura";
      state.captureConsentGiven = true;
    } else if (st.state === "no-disponible") {
      pill.textContent = "Captura: no disponible";
      pill.classList.add("status-capture-unavail");
      btn.textContent = "Ver permisos";
    } else {
      pill.textContent = "Captura: desactivada";
      pill.classList.add("status-capture-off");
      btn.textContent = "Activar captura";
    }

    if (st.state === "no-disponible" && (st.reason || st.instructions)) {
      clear(banner);
      banner.appendChild(el("strong", "", `Captura pasiva no disponible: ${st.reason || "sin permiso"}. `));
      if (st.instructions) {
        banner.appendChild(document.createTextNode(st.instructions));
      }
      banner.classList.remove("hidden");
    } else if (st.state === "activa" && st.cpu_warning && st.cpu_warning_msg) {
      clear(banner);
      banner.appendChild(el("strong", "", "Aviso de rendimiento: "));
      banner.appendChild(document.createTextNode(st.cpu_warning_msg));
      banner.classList.remove("hidden");
    } else {
      banner.classList.add("hidden");
    }
  }

  function openCaptureModal(mode) {
    const modal = document.getElementById("capture-modal");
    const title = document.getElementById("capture-modal-title");
    const body = document.getElementById("capture-modal-body");
    const confirmBtn = document.getElementById("capture-modal-confirm");
    clear(body);

    const st = state.captureStatus || {};
    if (mode === "unavailable") {
      title.textContent = "Captura pasiva no disponible";
      body.appendChild(el("p", "", `Motivo: ${st.reason || "el sistema operativo no concedió permiso de captura."}`));
      if (st.instructions) {
        body.appendChild(el("p", "", "Cómo conceder el permiso en este sistema operativo (pqc-monitor no ejecuta comandos privilegiados):"));
        body.appendChild(el("pre", "", st.instructions));
      }
      confirmBtn.textContent = "Reintentar";
    } else {
      title.textContent = "Activar captura pasiva de handshakes";
      const p1 = el("p");
      p1.appendChild(el("strong", "", "Qué metadatos se leen: "));
      p1.appendChild(document.createTextNode("únicamente ClientHello y ServerHello de TLS, mensajes KEXINIT de SSH y paquetes Initial de QUIC para confirmar el grupo negociado, el SNI y detectar posibles downgrades."));
      body.appendChild(p1);

      const p2 = el("p");
      p2.appendChild(el("strong", "", "Privacidad garantizada: "));
      p2.appendChild(document.createTextNode("el tráfico de aplicación nunca se descifra ni se inspecciona, y nunca se escriben paquetes ni archivos pcap en disco. Los búferes viven solo en memoria (máx. 16 KiB por flujo, expiran en 10 s)."));
      body.appendChild(p2);

      const p3 = el("p");
      p3.appendChild(el("strong", "", "Sin elevación de privilegios: "));
      p3.appendChild(document.createTextNode("pqc-monitor usa solo los permisos que tu usuario ya tenga (access_bpf en macOS, cap_net_raw en Linux o Npcap sin restricción en Windows)."));
      body.appendChild(p3);

      confirmBtn.textContent = "Entiendo, activar captura";
    }

    modal.classList.remove("hidden");
  }

  function closeCaptureModal() {
    document.getElementById("capture-modal").classList.add("hidden");
  }

  async function applySetCapture(enabled) {
    const toggleBtn = document.getElementById("capture-toggle");
    toggleBtn.disabled = true;
    try {
      let st;
      if (isDesktopMode()) {
        st = await window.go.main.DesktopApp.SetCapture(enabled);
      } else {
        const resp = await fetch("/api/capture", {
          method: "POST",
          credentials: "same-origin",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ enabled }),
        });
        st = await resp.json();
      }
      if (st && st.state) {
        state.captureStatus = st;
        renderCaptureStatus();
        if (enabled && st.state === "no-disponible") {
          openCaptureModal("unavailable");
        }
      }
    } catch (err) {
      state.captureStatus = {
        state: "no-disponible",
        reason: String(err),
      };
      renderCaptureStatus();
    } finally {
      toggleBtn.disabled = false;
    }
  }

  // Rendering: Summary cards
  function renderSummary() {
    const s = state.snapshot.summary || {};
    document.getElementById("metric-apps-seen").textContent = String(s.apps_seen || 0);
    document.getElementById("metric-total-conns").textContent = `${s.total_connections || 0} conexiones`;
    document.getElementById("metric-protected-pct").textContent = formatPercent(s.protected_percent);
    const confirmed = s.confirmed_protected_connections || 0;
    document.getElementById("metric-protected-count").textContent =
      `${s.protected_connections || 0}/${s.total_connections || 0} protegidas (${confirmed} confirmadas)`;
    document.getElementById("metric-apps-update").textContent = String(s.apps_to_update || 0);
    document.getElementById("metric-without-pqc").textContent = String(s.destinations_without_pqc || 0);
    document.getElementById("metric-downgrades").textContent = String(s.possible_downgrade_connections || 0);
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
      const td = el("td", "empty-cell", "Esperando conexiones activas…");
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
      const rightBadges = el("div");
      rightBadges.appendChild(makeTransportBadge(c.transport));
      rightBadges.appendChild(document.createTextNode(" "));
      rightBadges.appendChild(makeVerdictBadge(c, isPendingConn(c)));
      top.appendChild(rightBadges);
      card.appendChild(top);

      const proto = (c.probe && c.probe.protocol) || (c.observation && c.observation.protocol) || "—";
      const tlsVer = (c.observation && c.observation.tls_version_name) || (c.probe && c.probe.tls_version_name) || "";
      const verSuffix = tlsVer ? ` (${tlsVer})` : "";
      card.appendChild(el("div", "dest-kv", `Protocolo: ${proto.toUpperCase()}${verSuffix} · KEX/Grupo: ${formatKEX(c.probe, c.observation)}`));

      // Show observed handshake details (offered groups + chosen group) when present.
      if (c.observation) {
        const obs = c.observation;
        if (Array.isArray(obs.offered_groups) && obs.offered_groups.length > 0) {
          card.appendChild(el("div", "dest-kv mono", `Grupos ofrecidos: ${obs.offered_groups.join(", ")}`));
        }
        if (Array.isArray(obs.key_share_groups) && obs.key_share_groups.length > 0) {
          card.appendChild(el("div", "dest-kv mono", `Key shares: ${obs.key_share_groups.join(", ")}`));
        }
        if (obs.selected_group) {
          card.appendChild(el("div", "dest-kv mono", `Grupo elegido (observado): ${obs.selected_group}`));
        }
        if (Array.isArray(obs.ssh_client_kex) && obs.ssh_client_kex.length > 0) {
          card.appendChild(el("div", "dest-kv mono", `KEX cliente SSH: ${obs.ssh_client_kex.slice(0, 4).join(", ")}`));
        }
        if (obs.selected_kex) {
          card.appendChild(el("div", "dest-kv mono", `KEX elegido (observado): ${obs.selected_kex}`));
        }
      }

      card.appendChild(el("div", "dest-kv", `Certificado/Banner: ${formatCertOrBanner(c.probe, c.observation)}`));

      const nameInfo = c.hostname
        ? `${c.hostname} (${c.name_source || "dns"}, ${c.name_confidence || "alta"}${c.ech_front ? ", frontal ECH" : ""})`
        : "Solo IP";
      card.appendChild(el("div", "dest-kv", `Nombre: ${nameInfo}`));
      card.appendChild(
        el(
          "div",
          "dest-kv",
          `Evidencia: ${c.evidence || "estimada"} · Visto: ${formatTime(c.first_seen)} → ${formatTime(c.last_seen)} (${c.active ? "activa" : "inactiva"})`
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
    if (f === "downgrade" && conn.verdict !== "posible-downgrade") return false;

    const q = state.connSearch.trim().toLowerCase();
    if (!q) return true;
    const haystack = [
      conn.app_name,
      conn.client && conn.client.app_name,
      conn.hostname,
      conn.remote_ip,
      conn.transport,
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
      td.colSpan = 10;
      tr.appendChild(td);
      tbody.appendChild(tr);
      return;
    }

    for (const c of filtered) {
      const tr = el("tr");
      const appDisplay = (c.client && c.client.app_name) || c.app_name || "sin acceso";

      const tdApp = el("td");
      tdApp.appendChild(el("div", "", appDisplay));
      tdApp.appendChild(el("div", "muted mono", c.pid ? `PID ${c.pid}` : "sin PID"));
      tr.appendChild(tdApp);

      const tdDest = el("td");
      tdDest.appendChild(makeDestinationNode(c));
      if (needsManualHostname(c)) {
        tdDest.appendChild(makeManualProbeButton(c));
      }
      tr.appendChild(tdDest);

      const tdTransport = el("td");
      tdTransport.appendChild(makeTransportBadge(c.transport));
      tr.appendChild(tdTransport);

      const proto = (c.probe && c.probe.protocol) || (c.observation && c.observation.protocol) || "—";
      tr.appendChild(el("td", "mono", proto.toUpperCase()));

      const tdKex = el("td", "mono", formatKEX(c.probe, c.observation));
      if (c.observation && Array.isArray(c.observation.offered_groups) && c.observation.offered_groups.length > 0) {
        tdKex.title = `Grupos ofrecidos por el cliente: ${c.observation.offered_groups.join(", ")}`;
      }
      tr.appendChild(tdKex);

      tr.appendChild(el("td", "muted", formatCertOrBanner(c.probe, c.observation)));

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
    const right = el("div");
    if (res.transport) {
      right.appendChild(makeTransportBadge(res.transport));
      right.appendChild(document.createTextNode(" "));
    }
    const stateBadge = el("span", `badge badge-${serverStateToBadge(res.server_state)}`, `Servidor: ${res.server_state || "desconocido"}`);
    right.appendChild(stateBadge);
    top.appendChild(right);
    box.appendChild(top);

    const dl = el("dl", "probe-dl");
    const addRow = (k, v) => {
      if (v === undefined || v === null || v === "") return;
      dl.appendChild(el("dt", "", k));
      dl.appendChild(el("dd", "mono", v));
    };

    if (res.transport) addRow("Transporte", res.transport.toUpperCase());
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
      const trLabel = item.transport ? ` [${item.transport.toUpperCase()}]` : "";
      left.appendChild(el("div", "mono", `${item.host}:${item.port}${trLabel}`));
      left.appendChild(el("div", "muted", `${formatKEX(item)} · ${formatTime(item.probed_at)}`));
      btn.appendChild(left);
      btn.appendChild(el("span", `badge badge-${serverStateToBadge(item.server_state)}`, item.server_state || "desconocido"));
      btn.addEventListener("click", () => renderProbeResult(item));
      list.appendChild(btn);
    }
  }

  function applySnapshot(snap) {
    if (!snap) return;
    state.snapshot = snap;
    if (snap.capture && snap.capture.state) {
      state.captureStatus = snap.capture;
    }
    renderAll();
  }

  function renderAll() {
    renderCaptureStatus();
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

  // Networking: Snapshot + live updates
  async function loadSnapshot() {
    try {
      if (isDesktopMode()) {
        const snap = await window.go.main.DesktopApp.GetSnapshot();
        applySnapshot(snap);
        return;
      }
      const resp = await fetch("/api/snapshot", { credentials: "same-origin" });
      if (!resp.ok) return;
      applySnapshot(await resp.json());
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
        applySnapshot(snap);
      });
      window.runtime.EventsOn("capture-status", (capSt) => {
        if (capSt && capSt.state) {
          state.captureStatus = capSt;
          renderCaptureStatus();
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
        applySnapshot(JSON.parse(ev.data));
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

    // Capture toggle & consent modal
    document.getElementById("capture-toggle").addEventListener("click", () => {
      const cur = (state.captureStatus && state.captureStatus.state) || "desactivada";
      if (cur === "activa") {
        applySetCapture(false);
        return;
      }
      if (cur === "no-disponible") {
        openCaptureModal("unavailable");
        return;
      }
      if (!state.captureConsentGiven) {
        openCaptureModal("consent");
        return;
      }
      applySetCapture(true);
    });

    document.getElementById("capture-modal-close").addEventListener("click", closeCaptureModal);
    document.getElementById("capture-modal-cancel").addEventListener("click", closeCaptureModal);
    document.getElementById("capture-modal-confirm").addEventListener("click", () => {
      state.captureConsentGiven = true;
      closeCaptureModal();
      applySetCapture(true);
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
      const quicCb = document.getElementById("probe-quic");
      const submitBtn = document.getElementById("probe-submit");
      const target = input.value.trim();
      const useQUIC = Boolean(quicCb && quicCb.checked);
      if (!target) return;

      submitBtn.disabled = true;
      submitBtn.textContent = "Sondeando…";
      try {
        if (isDesktopMode()) {
          const transport = useQUIC ? "quic" : "tcp";
          const data = typeof window.go.main.DesktopApp.ProbeHostWithTransport === "function"
            ? await window.go.main.DesktopApp.ProbeHostWithTransport(target, transport)
            : await window.go.main.DesktopApp.ProbeHost(target);
          renderProbeResult(data);
          state.probeHistory.unshift(data);
          renderProbeHistory();
          return;
        }
        const resp = await fetch("/api/probe", {
          method: "POST",
          credentials: "same-origin",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ target, quic: useQUIC }),
        });
        const data = await resp.json();
        if (!resp.ok) {
          renderProbeResult({
            host: target,
            port: 0,
            transport: useQUIC ? "quic" : "tcp",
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
          transport: useQUIC ? "quic" : "tcp",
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
