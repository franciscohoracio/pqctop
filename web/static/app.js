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
    capturePreflight: null,
    captureModalMode: "ready",
    captureConsentGiven: false,
    activeTab: "apps",
    selectedAppKey: null,
    systemAppsCollapsed: false,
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

  // Universal 3-tier CSP-safe SVG icons (macOS, Windows, Linux)
  const SVG_NS = "http://www.w3.org/2000/svg";

  function svgEl(tag, attrs) {
    const node = document.createElementNS(SVG_NS, tag);
    if (attrs) {
      for (const [k, v] of Object.entries(attrs)) {
        node.setAttribute(k, String(v));
      }
    }
    return node;
  }

  function buildSvgIcon(shapes) {
    const svg = svgEl("svg", {
      viewBox: "0 0 24 24",
      width: "16",
      height: "16",
      fill: "none",
      stroke: "currentColor",
      "stroke-width": "1.9",
      "stroke-linecap": "round",
      "stroke-linejoin": "round",
      "aria-hidden": "true",
    });
    for (const s of shapes) {
      svg.appendChild(svgEl(s.tag, s.attrs));
    }
    return svg;
  }

  const ICON_SHAPES = {
    chrome: [
      { tag: "circle", attrs: { cx: 12, cy: 12, r: 9 } },
      { tag: "circle", attrs: { cx: 12, cy: 12, r: 3.5 } },
      { tag: "line", attrs: { x1: 12, y1: 8.5, x2: 20.2, y2: 8.5 } },
      { tag: "line", attrs: { x1: 8.9, y1: 13.8, x2: 4.9, y2: 6.8 } },
      { tag: "line", attrs: { x1: 15, y1: 13.8, x2: 11, y2: 20.8 } },
    ],
    edge: [
      { tag: "path", attrs: { d: "M20 13a8 8 0 1 0-7.5 8c2.6 0 5-1.1 6.5-3" } },
      { tag: "path", attrs: { d: "M6.5 14.5c1.5-2.5 4.2-4 7.5-4 2.2 0 4 .7 5.5 2" } },
      { tag: "circle", attrs: { cx: 12.5, cy: 14.5, r: 2.5 } },
    ],
    firefox: [
      { tag: "circle", attrs: { cx: 12, cy: 12, r: 9 } },
      { tag: "path", attrs: { d: "M15.5 7.5c-2.5 0-4.5 1.8-4.5 4.2 0 2.1 1.6 3.8 3.7 3.8 1.5 0 2.8-.8 3.5-2" } },
      { tag: "path", attrs: { d: "M8.5 7.5c-.8 1.5-1 3.3-.4 5.1.8 2.4 3 4.1 5.6 4.1" } },
    ],
    safari: [
      { tag: "circle", attrs: { cx: 12, cy: 12, r: 9 } },
      { tag: "polygon", attrs: { points: "16.2 7.8 14 14 7.8 16.2 10 10 16.2 7.8" } },
    ],
    ssh: [
      { tag: "rect", attrs: { x: 4, y: 11, width: 16, height: 10, rx: 2 } },
      { tag: "path", attrs: { d: "M8 11V7a4 4 0 0 1 8 0v4" } },
      { tag: "path", attrs: { d: "M10 16l1.5 1.5L14 15" } },
    ],
    vscode: [
      { tag: "path", attrs: { d: "M16.5 3.5L20 5.3v13.4l-3.5 1.8L7.5 12l9-8.5z" } },
      { tag: "path", attrs: { d: "M4 8.5l3.5 3.5L4 15.5" } },
    ],
    slack: [
      { tag: "line", attrs: { x1: 9, y1: 4, x2: 9, y2: 20 } },
      { tag: "line", attrs: { x1: 15, y1: 4, x2: 15, y2: 20 } },
      { tag: "line", attrs: { x1: 4, y1: 9, x2: 20, y2: 9 } },
      { tag: "line", attrs: { x1: 4, y1: 15, x2: 20, y2: 15 } },
    ],
    discord: [
      { tag: "path", attrs: { d: "M7.5 7.5c2.8-1 6.2-1 9 0l1.5 7.5c-1.8 1.3-3.5 1.8-4.5 1.8l-.8-1.5h-1.4l-.8 1.5c-1 0-2.7-.5-4.5-1.8l1.5-7.5z" } },
      { tag: "circle", attrs: { cx: 10, cy: 12, r: 1 } },
      { tag: "circle", attrs: { cx: 14, cy: 12, r: 1 } },
    ],
    docker: [
      { tag: "rect", attrs: { x: 6, y: 9, width: 3, height: 3 } },
      { tag: "rect", attrs: { x: 10, y: 9, width: 3, height: 3 } },
      { tag: "rect", attrs: { x: 14, y: 9, width: 3, height: 3 } },
      { tag: "rect", attrs: { x: 10, y: 5, width: 3, height: 3 } },
      { tag: "path", attrs: { d: "M3 13h17c-.5 4-3.5 6-8.5 6S3.5 17 3 13z" } },
    ],
    git: [
      { tag: "circle", attrs: { cx: 7, cy: 6, r: 2.2 } },
      { tag: "circle", attrs: { cx: 7, cy: 18, r: 2.2 } },
      { tag: "circle", attrs: { cx: 17, cy: 10, r: 2.2 } },
      { tag: "line", attrs: { x1: 7, y1: 8.2, x2: 7, y2: 15.8 } },
      { tag: "path", attrs: { d: "M17 12.2c0 3-2 4.5-10 4.5" } },
    ],
    curl: [
      { tag: "path", attrs: { d: "M5 9h14" } },
      { tag: "path", attrs: { d: "M15 5l4 4-4 4" } },
      { tag: "path", attrs: { d: "M19 15H5" } },
      { tag: "path", attrs: { d: "M9 11l-4 4 4 4" } },
    ],
    system: [
      { tag: "rect", attrs: { x: 7, y: 7, width: 10, height: 10, rx: 2 } },
      { tag: "rect", attrs: { x: 10, y: 10, width: 4, height: 4 } },
      { tag: "line", attrs: { x1: 9, y1: 3, x2: 9, y2: 7 } },
      { tag: "line", attrs: { x1: 15, y1: 3, x2: 15, y2: 7 } },
      { tag: "line", attrs: { x1: 9, y1: 17, x2: 9, y2: 21 } },
      { tag: "line", attrs: { x1: 15, y1: 17, x2: 15, y2: 21 } },
      { tag: "line", attrs: { x1: 3, y1: 9, x2: 7, y2: 9 } },
      { tag: "line", attrs: { x1: 3, y1: 15, x2: 7, y2: 15 } },
      { tag: "line", attrs: { x1: 17, y1: 9, x2: 21, y2: 9 } },
      { tag: "line", attrs: { x1: 17, y1: 15, x2: 21, y2: 15 } },
    ],
    browser: [
      { tag: "circle", attrs: { cx: 12, cy: 12, r: 9 } },
      { tag: "line", attrs: { x1: 3.5, y1: 12, x2: 20.5, y2: 12 } },
      { tag: "path", attrs: { d: "M12 3a13.5 13.5 0 0 1 0 18a13.5 13.5 0 0 1 0-18z" } },
    ],
    cli: [
      { tag: "rect", attrs: { x: 3, y: 4, width: 18, height: 16, rx: 2.5 } },
      { tag: "polyline", attrs: { points: "7.5 10 10.5 12.5 7.5 15" } },
      { tag: "line", attrs: { x1: 12.5, y1: 15, x2: 16.5, y2: 15 } },
    ],
  };

  function execBaseName(execPath) {
    if (!execPath) return "";
    const parts = String(execPath).replace(/\\/g, "/").split("/");
    return (parts[parts.length - 1] || "").toLowerCase();
  }

  function resolveKnownOrCategoryIcon(app) {
    const name = String((app && app.app_name) || "").toLowerCase().trim();
    const base = execBaseName(app && app.executable);
    const combined = `${name} ${base}`;

    // Tier 1: Known applications
    if (combined.includes("chrome")) return { key: "chrome", cls: "app-icon-chrome" };
    if (combined.includes("edge") || base === "msedge.exe" || base === "msedge") return { key: "edge", cls: "app-icon-edge" };
    if (combined.includes("firefox")) return { key: "firefox", cls: "app-icon-firefox" };
    if (name === "safari" || base === "safari") return { key: "safari", cls: "app-icon-safari" };
    if (name === "openssh" || base === "ssh" || base === "ssh.exe") return { key: "ssh", cls: "app-icon-ssh" };
    if (combined.includes("visual studio code") || base === "code" || base === "code.exe" || name === "code") return { key: "vscode", cls: "app-icon-vscode" };
    if (combined.includes("slack")) return { key: "slack", cls: "app-icon-slack" };
    if (combined.includes("discord")) return { key: "discord", cls: "app-icon-discord" };
    if (combined.includes("docker")) return { key: "docker", cls: "app-icon-docker" };
    if (name === "git" || base === "git" || base === "git.exe" || base.startsWith("git-remote-")) return { key: "git", cls: "app-icon-git" };
    if (name === "curl" || base === "curl" || base === "curl.exe") return { key: "curl", cls: "app-icon-curl" };

    // Tier 2: Categories (system, browser, CLI)
    if (app && app.is_system) return { key: "system", cls: "app-icon-system" };
    if (/(browser|webkit|chromium|brave|arc\b|vivaldi|opera|zen)/.test(combined)) {
      return { key: "browser", cls: "app-icon-browser" };
    }
    if (/(wget|python|node|ruby|java|npm|pnpm|yarn|cargo|rustc|brew|telnet|openssl|scp|sftp|rsync|kubectl|helm|terraform|\bgo\b|\bgh\b|\bnc\b|ncat)/.test(combined)) {
      return { key: "cli", cls: "app-icon-cli" };
    }

    return null;
  }

  function computeMonogram(appName) {
    const raw = String(appName || "").trim();
    if (!raw || raw.toLowerCase() === "sin acceso") return "?";
    // For reverse-DNS identifiers (e.g. org.example.Tool), use the trailing segment.
    let target = raw;
    if (/^[a-z0-9-]+\.[a-z0-9-]+\./i.test(raw)) {
      const segs = raw.split(".").filter(Boolean);
      target = segs[segs.length - 1] || raw;
    }
    const words = target.split(/[\s._-]+/).filter(Boolean);
    if (words.length >= 2) {
      return (words[0][0] + words[1][0]).toUpperCase();
    }
    return target.slice(0, 2).toUpperCase();
  }

  function hashString(str) {
    let h = 5381;
    for (let i = 0; i < str.length; i++) {
      h = ((h << 5) + h) ^ str.charCodeAt(i);
    }
    return Math.abs(h);
  }

  function makeAppIcon(app) {
    const match = resolveKnownOrCategoryIcon(app);
    if (match && ICON_SHAPES[match.key]) {
      const box = el("span", `app-icon ${match.cls}`);
      box.setAttribute("aria-hidden", "true");
      box.appendChild(buildSvgIcon(ICON_SHAPES[match.key]));
      return box;
    }
    const name = String((app && app.app_name) || "");
    const paletteIdx = hashString(name.toLowerCase()) % 8;
    const box = el("span", `app-icon app-avatar app-avatar-${paletteIdx}`, computeMonogram(name));
    box.setAttribute("aria-hidden", "true");
    return box;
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

  async function fetchCapturePreflight() {
    try {
      if (isDesktopMode() && typeof window.go.main.DesktopApp.CheckCaptureReadiness === "function") {
        const res = await window.go.main.DesktopApp.CheckCaptureReadiness();
        if (res && typeof res.ready === "boolean") {
          state.capturePreflight = res;
          return res;
        }
      } else {
        const resp = await fetch("/api/capture/preflight", { credentials: "same-origin" });
        const res = await resp.json();
        if (res && typeof res.ready === "boolean") {
          state.capturePreflight = res;
          return res;
        }
      }
    } catch (err) {
      const fallback = {
        os: "",
        ready: false,
        summary: "No se pudo verificar los requisitos del sistema operativo.",
        checks: [
          {
            id: "preflight_error",
            label: "Verificación previa",
            status: "fail",
            detail: String(err),
          },
        ],
        steps: [],
      };
      state.capturePreflight = fallback;
      return fallback;
    }

    const fallback = {
      os: "",
      ready: false,
      summary: "El diagnóstico previo no devolvió un resultado válido.",
      checks: [],
      steps: [],
    };
    state.capturePreflight = fallback;
    return fallback;
  }

  function preflightIconGlyph(status) {
    if (status === "ok") return "✓";
    if (status === "warn") return "!";
    return "✕";
  }

  function buildPreflightChecklist(checks) {
    const list = el("ul", "preflight-list");
    for (const ch of checks || []) {
      const status = ch.status === "ok" || ch.status === "warn" ? ch.status : "fail";
      const item = el("li", `preflight-item preflight-${status}`);
      const icon = el("span", "preflight-icon", preflightIconGlyph(status));
      icon.setAttribute("aria-hidden", "true");
      item.appendChild(icon);

      const textCol = el("div", "preflight-text");
      textCol.appendChild(el("strong", "", ch.label || ch.id || "Requisito"));
      if (ch.detail) {
        textCol.appendChild(el("span", "preflight-detail", ch.detail));
      }
      item.appendChild(textCol);
      list.appendChild(item);
    }
    return list;
  }

  function buildRemediationSteps(steps) {
    const list = el("ol", "remediation-list");
    for (const step of steps || []) {
      const li = el("li", "remediation-step");
      const wrap = el("div", "remediation-step-content");
      wrap.appendChild(el("strong", "", step.title || "Paso"));
      if (step.detail) {
        wrap.appendChild(el("p", "remediation-detail", step.detail));
      }
      if (step.command) {
        const cmdBox = el("div", "remediation-cmd-box");
        cmdBox.appendChild(el("code", "remediation-cmd", step.command));
        const copyBtn = el("button", "btn btn-secondary btn-small", "Copiar");
        copyBtn.type = "button";
        copyBtn.addEventListener("click", async () => {
          const ok = await copyTextToClipboard(step.command);
          copyBtn.textContent = ok ? "Copiado ✓" : "No disponible";
          window.setTimeout(() => {
            copyBtn.textContent = "Copiar";
          }, 1800);
        });
        cmdBox.appendChild(copyBtn);
        wrap.appendChild(cmdBox);
      }
      if (isExternalURL(step.url)) {
        const link = el("a", "remediation-link", step.url);
        link.href = step.url;
        link.target = "_blank";
        link.rel = "noopener noreferrer";
        wrap.appendChild(link);
      }
      li.appendChild(wrap);
      list.appendChild(li);
    }
    return list;
  }

  function renderCaptureModal(mode, pf, extraNote) {
    const modal = document.getElementById("capture-modal");
    const title = document.getElementById("capture-modal-title");
    const body = document.getElementById("capture-modal-body");
    const cancelBtn = document.getElementById("capture-modal-cancel");
    const confirmBtn = document.getElementById("capture-modal-confirm");
    clear(body);

    state.captureModalMode = mode;
    confirmBtn.disabled = false;

    if (mode === "loading") {
      title.textContent = "Verificando requisitos de captura…";
      body.appendChild(
        el("p", "", "Comprobando permisos y capacidades del sistema operativo en modo de solo lectura (sin pedir privilegios)…")
      );
      cancelBtn.textContent = "Cancelar";
      confirmBtn.textContent = "Verificando…";
      confirmBtn.disabled = true;
      modal.classList.remove("hidden");
      return;
    }

    if (mode === "diagnostics") {
      title.textContent = "Requisitos de captura en este sistema operativo";
      const summaryText = (pf && pf.summary) ||
        (state.captureStatus && state.captureStatus.reason) ||
        "El sistema operativo aún no cumple los requisitos para activar la captura pasiva.";
      body.appendChild(el("div", "preflight-summary preflight-summary-fail", summaryText));

      if (pf && Array.isArray(pf.checks) && pf.checks.length > 0) {
        body.appendChild(el("h4", "preflight-section-title", "Estado de requisitos"));
        body.appendChild(buildPreflightChecklist(pf.checks));
      }

      if (pf && Array.isArray(pf.steps) && pf.steps.length > 0) {
        body.appendChild(el("h4", "preflight-section-title", "Cómo habilitar la captura"));
        body.appendChild(buildRemediationSteps(pf.steps));
      } else if (state.captureStatus && state.captureStatus.instructions) {
        body.appendChild(el("pre", "", state.captureStatus.instructions));
      }

      const noteText = extraNote ||
        "pqc-monitor nunca ejecuta comandos privilegiados automáticamente. Cuando termines los pasos, pulsa «Verificar de nuevo».";
      body.appendChild(el("p", "preflight-note", noteText));

      cancelBtn.textContent = "Cerrar";
      confirmBtn.textContent = "Verificar de nuevo";
      modal.classList.remove("hidden");
      return;
    }

    // Mode "ready": OS checks passed; show privacy notice + green checklist + activate action.
    title.textContent = "Activar captura pasiva de handshakes";
    if (pf && pf.summary) {
      body.appendChild(el("div", "preflight-summary preflight-summary-ok", `✓ ${pf.summary}`));
    }
    if (pf && Array.isArray(pf.checks) && pf.checks.length > 0) {
      body.appendChild(buildPreflightChecklist(pf.checks));
    }

    const p1 = el("p");
    p1.appendChild(el("strong", "", "Qué metadatos se leen: "));
    p1.appendChild(
      document.createTextNode(
        "únicamente ClientHello y ServerHello de TLS, mensajes KEXINIT de SSH y paquetes Initial de QUIC para confirmar el grupo negociado, el SNI y detectar posibles downgrades; y, de las respuestas DNS sin cifrar a consultas de este equipo, solo el nombre consultado y sus direcciones, para nombrar los destinos. Los nombres DNS se guardan solo en memoria (máx. 30 min) y se borran al detener la captura."
      )
    );
    body.appendChild(p1);

    const p2 = el("p");
    p2.appendChild(el("strong", "", "Privacidad garantizada: "));
    p2.appendChild(
      document.createTextNode(
        "el tráfico de aplicación nunca se descifra ni se inspecciona, y nunca se escriben paquetes ni archivos pcap en disco. Los búferes viven solo en memoria (máx. 16 KiB por flujo, expiran en 10 s)."
      )
    );
    body.appendChild(p2);

    const p3 = el("p");
    p3.appendChild(el("strong", "", "Conexiones ya abiertas: "));
    p3.appendChild(
      document.createTextNode(
        "la captura solo observa handshakes nuevos. Si una app ya tenía conexiones abiertas, reiniciarla normalmente provocará nuevos handshakes para marcarla como observada."
      )
    );
    body.appendChild(p3);

    cancelBtn.textContent = "Cancelar";
    confirmBtn.textContent = state.captureConsentGiven ? "Activar captura" : "Entiendo, activar captura";
    modal.classList.remove("hidden");
  }

  function closeCaptureModal() {
    document.getElementById("capture-modal").classList.add("hidden");
  }

  async function openCapturePreflightFlow(allowSilentActivate) {
    const toggleBtn = document.getElementById("capture-toggle");
    toggleBtn.disabled = true;
    try {
      if (!allowSilentActivate) {
        renderCaptureModal("loading", null);
      }
      const pf = await fetchCapturePreflight();
      if (pf.ready) {
        if (allowSilentActivate && state.captureConsentGiven) {
          await applySetCapture(true);
          return;
        }
        renderCaptureModal("ready", pf);
      } else {
        renderCaptureModal("diagnostics", pf);
      }
    } finally {
      toggleBtn.disabled = false;
    }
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
          const pf = await fetchCapturePreflight();
          renderCaptureModal("diagnostics", pf);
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

  function buildAppRow(app) {
    const key = appKeyOf(app);
    const tr = el("tr", app.is_system ? "clickable system-app-row" : "clickable");
    if (state.selectedAppKey === key) tr.classList.add("selected");

    tr.addEventListener("click", () => {
      state.selectedAppKey = state.selectedAppKey === key ? null : key;
      renderApps();
    });

    const tdApp = el("td", "app-cell");
    const identity = el("div", "app-identity");
    identity.appendChild(makeAppIcon(app));

    const nameText = app.app_name || "sin acceso";
    const nameEl = el("span", "app-name", nameText);
    identity.appendChild(nameEl);

    if (app.is_system) {
      identity.appendChild(el("span", "sys-tag", "Sistema"));
    }

    identity.title = app.executable ? `${nameText}\n${app.executable}` : nameText;
    tdApp.appendChild(identity);
    tr.appendChild(tdApp);

    const ver = (app.client && app.client.version) || "—";
    tr.appendChild(el("td", "mono col-version", ver));

    const tdClient = el("td");
    tdClient.appendChild(makeClientChip(app.client));
    tr.appendChild(tdClient);

    tr.appendChild(el("td", "mono col-dests", String(app.destination_count || 0)));

    const tdBar = el("td");
    tdBar.appendChild(makeVerdictBar(app.verdict_counts, app.destination_count));
    tr.appendChild(tdBar);

    const tdVerdict = el("td");
    tdVerdict.appendChild(makeVerdictBadge(app.worst_verdict, false));
    tr.appendChild(tdVerdict);

    tr.appendChild(el("td", "col-action", app.action || "—"));
    return tr;
  }

  function buildSystemDividerRow(count) {
    const tr = el("tr", "group-divider-row");
    const td = el("td", "group-divider-cell");
    td.colSpan = 7;

    const expanded = !state.systemAppsCollapsed;
    const btn = el("button", "group-toggle");
    btn.type = "button";
    btn.setAttribute("aria-expanded", expanded ? "true" : "false");

    const chevron = svgEl("svg", {
      viewBox: "0 0 16 16",
      width: "14",
      height: "14",
      fill: "none",
      stroke: "currentColor",
      "stroke-width": "2",
      "stroke-linecap": "round",
      "stroke-linejoin": "round",
      "aria-hidden": "true",
      class: expanded ? "group-chevron expanded" : "group-chevron",
    });
    chevron.appendChild(svgEl("polyline", { points: "6 4 10 8 6 12" }));

    btn.appendChild(chevron);
    btn.appendChild(el("span", "group-toggle-label", "Componentes del sistema"));
    btn.appendChild(el("span", "group-count", String(count)));

    btn.addEventListener("click", () => {
      state.systemAppsCollapsed = !state.systemAppsCollapsed;
      renderApps();
    });

    td.appendChild(btn);
    tr.appendChild(td);
    return tr;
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

    const userApps = [];
    const systemApps = [];
    for (const app of apps) {
      if (app.is_system) {
        systemApps.push(app);
      } else {
        userApps.push(app);
      }
    }

    for (const app of userApps) {
      tbody.appendChild(buildAppRow(app));
    }

    if (systemApps.length > 0) {
      tbody.appendChild(buildSystemDividerRow(systemApps.length));
      if (!state.systemAppsCollapsed) {
        for (const app of systemApps) {
          tbody.appendChild(buildAppRow(app));
        }
      }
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

    const iconSlot = document.getElementById("detail-icon");
    if (iconSlot) {
      clear(iconSlot);
      iconSlot.appendChild(makeAppIcon(app));
    }

    document.getElementById("detail-title").textContent = app.app_name || "Aplicación";

    const sysTag = document.getElementById("detail-sys-tag");
    if (sysTag) {
      sysTag.classList.toggle("hidden", !app.is_system);
    }

    const metaParts = [];
    if (app.client && app.client.version) metaParts.push(`v${app.client.version}`);
    if (app.client && app.client.source) metaParts.push(`Fuente cliente: ${app.client.source}`);
    if (app.client && app.client.support) metaParts.push(`Capacidad: ${app.client.support}`);
    document.getElementById("detail-meta").textContent = metaParts.join(" · ") || "Sin metadatos adicionales";

    const pathBox = document.getElementById("detail-path-box");
    const pathEl = document.getElementById("detail-path");
    const copyBtn = document.getElementById("detail-copy-path");
    if (pathBox && pathEl) {
      if (app.executable) {
        pathEl.textContent = app.executable;
        pathBox.classList.remove("hidden");
        if (copyBtn) {
          copyBtn.dataset.copyValue = app.executable;
          copyBtn.textContent = "Copiar";
        }
      } else {
        pathEl.textContent = "";
        pathBox.classList.add("hidden");
        if (copyBtn) {
          copyBtn.dataset.copyValue = "";
        }
      }
    }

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

  function isExternalURL(url) {
    return typeof url === "string" && /^https?:\/\//i.test(url);
  }

  // In the desktop app, external links (e.g. the Npcap download in the capture diagnostics
  // and the Help) must open in the system browser: a plain target="_blank" navigation inside
  // the embedded WebView is not guaranteed to leave the app. In --web mode the browser
  // already handles target="_blank", so the click is left alone.
  function openExternalLinksInSystemBrowser() {
    document.addEventListener("click", (ev) => {
      const link = ev.target && ev.target.closest ? ev.target.closest("a[href]") : null;
      if (!link) {
        return;
      }
      const url = link.getAttribute("href");
      if (!isExternalURL(url)) {
        return;
      }
      if (isDesktopMode() && window.runtime && typeof window.runtime.BrowserOpenURL === "function") {
        ev.preventDefault();
        window.runtime.BrowserOpenURL(url);
      }
    });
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

  async function copyTextToClipboard(text) {
    if (!text) return false;
    if (navigator.clipboard && typeof navigator.clipboard.writeText === "function") {
      try {
        await navigator.clipboard.writeText(text);
        return true;
      } catch (_) {
        // Fall back to execCommand below.
      }
    }
    try {
      const ta = el("textarea", "sr-copy-area");
      ta.value = text;
      ta.setAttribute("readonly", "");
      document.body.appendChild(ta);
      ta.select();
      const ok = document.execCommand("copy");
      document.body.removeChild(ta);
      return Boolean(ok);
    } catch (_) {
      return false;
    }
  }

  let copyPathResetTimer = null;

  // Wire UI events
  function initEvents() {
    openExternalLinksInSystemBrowser();

    document.querySelectorAll(".tab").forEach((btn) => {
      btn.addEventListener("click", () => switchTab(btn.dataset.tab));
    });

    document.getElementById("detail-close").addEventListener("click", () => {
      state.selectedAppKey = null;
      renderApps();
    });

    const copyPathBtn = document.getElementById("detail-copy-path");
    if (copyPathBtn) {
      copyPathBtn.addEventListener("click", async () => {
        const val = copyPathBtn.dataset.copyValue || "";
        if (!val) return;
        const ok = await copyTextToClipboard(val);
        copyPathBtn.textContent = ok ? "Copiado ✓" : "No disponible";
        if (copyPathResetTimer) window.clearTimeout(copyPathResetTimer);
        copyPathResetTimer = window.setTimeout(() => {
          copyPathBtn.textContent = "Copiar";
        }, 1800);
      });
    }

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

    // Capture toggle & preflight / consent modal
    document.getElementById("capture-toggle").addEventListener("click", () => {
      const cur = (state.captureStatus && state.captureStatus.state) || "desactivada";
      if (cur === "activa") {
        applySetCapture(false);
        return;
      }
      const allowSilent = cur === "desactivada" && state.captureConsentGiven;
      openCapturePreflightFlow(allowSilent);
    });

    document.getElementById("capture-modal-close").addEventListener("click", closeCaptureModal);
    document.getElementById("capture-modal-cancel").addEventListener("click", closeCaptureModal);
    document.getElementById("capture-modal-confirm").addEventListener("click", async () => {
      if (state.captureModalMode === "diagnostics") {
        const confirmBtn = document.getElementById("capture-modal-confirm");
        confirmBtn.disabled = true;
        confirmBtn.textContent = "Verificando…";
        const pf = await fetchCapturePreflight();
        if (pf.ready) {
          renderCaptureModal("ready", pf);
        } else {
          renderCaptureModal(
            "diagnostics",
            pf,
            "Verificado de nuevo: aún faltan requisitos pendientes. Si acabas de añadir tu usuario a un grupo o aplicar setcap, recuerda reiniciar sesión o reabrir pqc-monitor."
          );
        }
        return;
      }
      if (state.captureModalMode === "ready") {
        state.captureConsentGiven = true;
        closeCaptureModal();
        applySetCapture(true);
      }
    });

    // exportURL maps a UI export format to the --web download endpoint; "cbom-anon" is the
    // anonymized CBOM (host name and home directory replaced).
    function exportURL(format) {
      if (format === "cbom-anon") {
        return "/api/export?format=cbom&anonymize=1";
      }
      return `/api/export?format=${encodeURIComponent(format)}`;
    }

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
        window.location.href = exportURL(format);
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
