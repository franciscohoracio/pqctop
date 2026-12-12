# Design

## Context

El proyecto parte de cero: no hay código. La motivación está en `proposal.md` (sección Why) y los requisitos en `specs/`. El diseño está condicionado por cuatro restricciones:
- aplicación de escritorio nativa para los tres sistemas operativos (sin abrir el navegador del usuario) y sin build de Node;
- sin privilegios de administrador;
- sin captura de paquetes;
- la herramienta debe ser honesta: mide la capacidad del servidor y estima la del cliente.

## Goals / Non-Goals

**Goals:**
- Entregar una app de escritorio nativa en macOS (`.app`), Windows (`.exe`) y Linux mediante compilación nativa en runners de GitHub Actions, manteniendo los paquetes `internal/*` portables y libres de cgo.
- Aislar todo el código específico de cada sistema operativo en archivos con build tags, de modo que el resto sea portable y testeable en cualquier plataforma.
- Hacer determinista el núcleo de la lógica (clasificación, veredictos, parser `KEXINIT`, comparación de versiones), con funciones puras que se puedan probar con tablas de casos.
- Mantener baja la carga de red y CPU: sondeos cacheados y acotados, y actualizaciones de la UI agrupadas.

**Non-Goals:**
- Persistir el historial entre ejecuciones.
- Soportar varios usuarios o acceso remoto a la GUI.
- Detectar la capacidad del cliente para bibliotecas TLS enlazadas dinámicamente (OpenSSL, Schannel, SecureTransport). Queda como `desconocido`.

## Decisions

### D1. Lenguaje: Go ≥ 1.26 (núcleo sin cgo, shell de escritorio Wails v2)
`crypto/tls` trae `X25519MLKEM768` por defecto desde la 1.24. `ConnectionState.CurveID` existe desde la 1.25. `SecP256r1MLKEM768` y `SecP384r1MLKEM1024` se añadieron en la 1.26. Además, Go ofrece `debug/buildinfo` y `embed`. Todo el núcleo (`internal/*`) permanece libre de cgo; solo la capa de ventana nativa (Wails v2) usa CGO contra el webview del sistema operativo.
*Alternativas descartadas:*
- **Rust con rustls / Tauri:** mayor complejidad de toolchain (Rust + Node).
- **Python:** no produce una app autocontenida y su TLS depende del OpenSSL del sistema.

### D2. App de escritorio con Wails v2 (webview nativo) sin Node
Wails v2 abre una ventana de aplicación nativa usando el webview del sistema operativo (`WKWebView` en macOS, `WebView2` en Windows, `WebKitGTK` en Linux) y sirve los archivos vanilla `web/static` directamente desde `embed.FS` mediante `AssetServer`, sin requerir Node.js ni npm y sin abrir el navegador del usuario ni abrir ningún puerto TCP local.
La comunicación frontend ↔ Go usa bindings tipados (`GetSnapshot`, `ProbeHost`, `SaveExport` con diálogo nativo *"Guardar como…"*) y eventos Wails en memoria.
Se conserva opcionalmente el modo servidor web local (`--web`) para entornos sin entorno gráfico o túneles SSH.
*Alternativas descartadas:*
- **Abrir el navegador del sistema:** experiencia menos integrada y requiere gestionar un puerto TCP local y cookies de sesión en el uso diario.
- **Fyne:** exige reescribir la interfaz completa en widgets propios y depende de OpenGL.
- **TUI:** menos accesible para usuarios no técnicos.

El icono en la bandeja del sistema (*system tray*) queda en el roadmap.

### D3. Actualización en vivo: eventos nativos Wails (y SSE en modo `--web`)
En la app de escritorio, el bus debounced del `store` (cada 500 ms) emite eventos `snapshot` directamente al webview mediante `runtime.EventsEmit`. En el modo opcional `--web`, el mismo bus alimenta SSE sobre `net/http` estándar con reconexión automática.
*Alternativa descartada:* WebSocket, que añade complejidad y dependencias sin aportar ventaja sobre eventos Wails ni sobre SSE.

### D4. Flujo de datos centralizado en un `store`
```text
sockets.Poller ──(conexiones)──▶ store ──(destinos nuevos)──▶ probe.Scheduler
names.Resolver ──(nombres)─────▶ store ◀──(resultados)────── probe.Scheduler
clientcap.Detector ──(capacidad por ejecutable)──▶ store
store ──(eventos agrupados cada 500 ms)──▶ Wails EventsEmit (o server SSE con --web) ──▶ UI
```
- El `store` es el único dueño del estado: un mapa por clave `(app, host, puerto)` protegido con un mutex.
- Al modificarse, recalcula los veredictos con funciones puras de `model`.
- Publica eventos en un canal con debounce.

Los productores no conocen la UI y la UI no conoce a los productores. Así cada componente se puede probar por separado.

### D5. Sondeo TLS con `crypto/tls` y verificación aparte
- `InsecureSkipVerify: true` para completar el handshake con cualquier certificado.
- Luego `x509.Certificate.Verify` con el pool del sistema, cuyo resultado se guarda como campo.
- `CurvePreferences` lista primero los grupos híbridos, de modo que el grupo que elige el servidor revela si soporta PQC.

Un solo handshake basta. No se intenta detectar ML-KEM puro (0x0200–0x0202) desde el cliente, porque Go no lo ofrece, pero el clasificador lo reconoce por si un servidor lo devuelve en el futuro.
*Alternativa descartada:* hacer dos handshakes (solo PQC y solo clásico). Duplica el ruido de red y no aporta nada para el veredicto.

### D6. Parser SSH propio en lugar de `golang.org/x/crypto/ssh`
Solo hace falta leer el banner y el primer paquete, que llega sin cifrar. Un parser de unas 80 líneas:
- evita una dependencia;
- no inicia el intercambio de claves;
- permite fijar límites estrictos: 35000 bytes por paquete, máximo 20 líneas previas al banner y timeout de 3 s.

Los fixtures binarios de varias versiones de OpenSSH sirven como tests.

### D7. Nombres de host: Windows primero, aproximación en el resto
- **Windows:** `DnsGetCacheDataTable` (no documentada, pero estable desde Windows 7) devuelve los nombres en caché. Para cada nombre se llama a `DnsQuery_W` con `DNS_QUERY_NO_WIRE_QUERY` para obtener sus IP sin generar tráfico. La tabla IP → nombre se refresca en cada lectura.
- **macOS y Linux:** no hay una API equivalente sin privilegios. Se usa PTR con validación hacia adelante y, como último recurso, el SAN del certificado.

El archivo `dnscache_other.go` devuelve vacío en los sistemas que no son Windows.

### D8. Base de conocimiento como JSON embebido y validado
`data/apps.json` se embebe en el binario y se fusiona con `--apps-db`; las entradas del usuario tienen prioridad.
- Las versiones se comparan por segmentos numéricos (`131.0.6778.85`) e ignoran los sufijos.
- Un test valida el esquema y exige que cada entrada tenga `source`.

Las apps de Chromium con su propia numeración (Brave, Opera, Vivaldi) quedan como `desconocido` en el MVP1 si no tienen una entrada propia.

### D9. Detección de versión por sistema operativo
- **Windows:** `GetFileVersionInfoSizeW`, `GetFileVersionInfoW` y `VerQueryValueW` (`\StringFileInfo\...\ProductVersion`, con fallback a `VS_FIXEDFILEINFO`), vía `golang.org/x/sys/windows`.
- **macOS:** se sube desde la ruta del ejecutable hasta el primer directorio `*.app` y se lee `Contents/Info.plist` con `howett.net/plist` (formato XML o binario). En apps con helpers, se usa el bundle `.app` más externo.
- **Linux:** se reporta desconocido, salvo con `debug/buildinfo` (aplica a todos los sistemas) y `ssh -V`.
- **Caché:** los resultados se guardan por ruta de ejecutable más `mtime`.

### D10. Seguridad del servidor local
Un middleware valida, en este orden: `Host`, luego el token (de la cookie, o del query `t` en la primera carga, que fija la cookie y redirige a `/` sin el token) y luego el `Origin` en los `POST`. El token se compara en tiempo constante.

### D11. Estructura de paquetes
```text
cmd/pqc-monitor/        main, flags, shell de escritorio Wails (desktop.go), apertura de navegador (--web)
internal/model/         tipos y funciones puras: ServerState, Verdict, Classify, Combine, Worst
internal/sockets/       Poller (gopsutil/v4)
internal/names/         Resolver + dnscache_windows.go / dnscache_other.go
internal/probe/         tls.go, ssh.go (parser), scheduler.go (semáforo + caché TTL)
internal/clientcap/     Detector, buildinfo, kb.go, version_{windows,darwin,linux}.go
internal/store/         estado, agregación por app, bus de eventos con debounce
internal/server/        rutas, middleware de seguridad, SSE, export (json/csv/md)
web/static/             index.html, app.js, styles.css
data/apps.json
wails.json
```

### D12. Distribución
Workflow de release en GitHub Actions al crear un tag `v*` usando una matriz nativa (`macos-latest`, `windows-latest`, `ubuntu-latest`) porque Wails v2 requiere CGO y SDKs nativos de cada SO. Se inyectan versión y commit con `-ldflags`, se empaquetan `pqc-monitor.app` (macOS), `pqc-monitor.exe` (Windows) y `pqc-monitor` (Linux) y se publican `checksums.txt`. En el MVP1 no se firma; el README explica cómo pasar Gatekeeper (`xattr -dr com.apple.quarantine pqc-monitor.app`) y SmartScreen.

## Risks / Trade-offs

- **[Riesgo] El resultado mide al servidor, no a la negociación real.** → Mitigación: el veredicto combinado se etiqueta como "probable"; la sección de ayuda y el README lo explican, y el modo inspector queda en el roadmap.
- **[Riesgo] Destinos detrás de CDN sin hostname en macOS y Linux** quedan `desconocido`. → Mitigación: la prueba manual se ofrece desde la fila y la métrica de cobertura lo hace visible.
- **[Riesgo] `DnsGetCacheDataTable` no está documentada** y podría cambiar. → Mitigación: si falla al cargarse, se pasa sin error a PTR y certificado; hay un test de integración en el CI de Windows.
- **[Riesgo] Se ignora el tráfico QUIC/HTTP3** (UDP), lo que subestima el tráfico de los navegadores hacia Google o Cloudflare. → Mitigación: se documenta como limitación; el sondeo QUIC queda en el roadmap.
- **[Riesgo] Los sondeos SSH generan logs `[preauth]`** y podrían disparar fail2ban o un EDR. → Mitigación: TTL de 30 min, `--no-ssh`, `--exclude` y `--no-private`, y advertencia en la ayuda.
- **[Riesgo] La base de conocimiento queda desactualizada o tiene errores.** → Mitigación: fuente obligatoria por entrada, campo `verified`, contribuciones vía PR y `--apps-db` para correcciones locales.
- **[Trade-off] Con la confianza `media` de los binarios Go,** una app que restringe sus `CurvePreferences` aparecería como `soporta` sin hacerlo. Se acepta y se indica en el tooltip de la fuente.
- **[Trade-off] Polling cada 2 s** en lugar de eventos del sistema operativo: pierde las conexiones que duran menos que el intervalo, pero es portable y no requiere privilegios.
- **[Riesgo] Binarios sin firmar,** que generan desconfianza y avisos del sistema operativo. → Mitigación: checksums y build reproducible; la firma queda para una versión posterior.

## Migration Plan

No aplica: es un proyecto nuevo. El despliegue consiste en publicar la release `v0.1.0` en GitHub.

## Open Questions

- Versiones mínimas exactas de la base de conocimiento inicial (Firefox, Safari/URLSession, OpenSSH 9.9 frente a 10.0, Edge). Se resuelven al poblar `apps.json` con sus fuentes; no cambian ni las specs ni el diseño.
- Nombre final del proyecto y del repositorio.
