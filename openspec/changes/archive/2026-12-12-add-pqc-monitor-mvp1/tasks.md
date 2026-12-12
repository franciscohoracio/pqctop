# Tasks

## 1. Base del proyecto

- [x] 1.1 Inicializar el módulo Go (`go.mod` con `go 1.26`), crear la estructura de paquetes de design D11 y un `main.go` mínimo; verificar que `go build ./...` compila.
- [x] 1.2 Añadir las dependencias `gopsutil/v4`, `golang.org/x/sys` y `howett.net/plist`; verificar que `CGO_ENABLED=0 GOOS={windows,darwin,linux} GOARCH={amd64,arm64} go build ./cmd/pqc-monitor` produce los 6 binarios.
- [x] 1.3 Crear el workflow de CI de GitHub Actions que ejecuta `go vet`, `go test ./...` en una matriz `ubuntu`/`macos`/`windows` y el build cruzado; verificar que pasa en verde con el esqueleto.
- [x] 1.4 Añadir `LICENSE` (Apache-2.0) y un `README.md` inicial con el propósito y la sección "Limitaciones" del spec `pqc-verdict`/`monitor-ui`; verificar que los dos archivos existen en la raíz.

## 2. Modelo y veredictos (`internal/model`)

- [x] 2.1 Definir los tipos `Connection`, `ProbeResult`, `ClientCapability`, `ServerState` y `Verdict`, con la serialización JSON que usará la exportación; verificar con un test de ida y vuelta JSON.
- [x] 2.2 Implementar `ClassifyServer` (grupos TLS PQC 0x11ec/0x11eb/0x11ed/0x0200–0x0202/0x6399, KEX SSH PQC, legacy, clásico, texto claro, desconocido); verificar con un test de tabla que cubre cada escenario de "Estado del servidor".
- [x] 2.3 Implementar `Combine` (servidor × cliente → veredicto), `Worst` (orden de severidad) y los mensajes de acción recomendada, incluida la versión mínima; verificar con un test de tabla que cubre todos los escenarios de "Veredicto combinado", "Acción recomendada" y "Veredicto agregado por aplicación".
- [x] 2.4 Implementar las métricas de resumen (apps vistas, % protegidas, apps por actualizar, destinos sin PQC, cobertura); verificar con un test que reproduce el escenario de cobertura del 80 % y confirma que solo `protegida` cuenta como protegida.

## 3. Descubrimiento de conexiones (`internal/sockets`, `internal/names`)

- [x] 3.1 Implementar el `Poller` con gopsutil v4: intervalo configurable, filtro de loopback/link-local/multicast y la marca "sin acceso" cuando no se puede leer el proceso; verificar con un test que abre un listener y un cliente TCP locales y los ve (usando una IP no loopback de la máquina, o probando el filtro con datos inyectados).
- [x] 3.2 Implementar el historial de sesión en el `Poller`/`store` (`first_seen`, `last_seen`, inactiva, deduplicación por app+destino); verificar con un test de dos lecturas simuladas.
- [x] 3.3 Implementar en `names` la resolución PTR con validación hacia adelante y el registro de fuente y confianza; verificar con un test que usa un resolver inyectado para los casos validado y no validado.
- [x] 3.4 Implementar `dnscache_windows.go` (`DnsGetCacheDataTable` + `DnsQuery_W` con `DNS_QUERY_NO_WIRE_QUERY`) y `dnscache_other.go` (vacío), con fallback silencioso si la DLL o la función no están; verificar en el CI de Windows con un test que resuelve un dominio, lo encuentra en la caché y asocia su IP.
- [x] 3.5 Exponer `pqc-monitor --json` en una primera versión (solo conexiones y nombres); verificar ejecutándolo manualmente en macOS y viendo una conexión de un navegador con su PID y nombre.

## 4. Sondeos (`internal/probe`)

- [x] 4.1 Implementar el sondeo TLS (D5): SNI, `CurvePreferences` con los grupos híbridos primero, versión, suite, `CurveID` y datos del certificado con verificación separada; verificar con tests contra servidores `httptest` TLS locales configurados con solo `X25519`, con `X25519MLKEM768`, con solo TLS 1.2 y con un certificado autofirmado.
- [x] 4.2 Implementar el parser SSH (D6): banner, líneas previas, paquete `KEXINIT` y límites de 35000 bytes y 20 líneas; verificar con fixtures binarios de OpenSSH 8.x, 9.x y 10.x, uno truncado y uno con longitud excesiva.
- [x] 4.3 Implementar el sondeo SSH sobre el parser con un timeout de 3 s y cierre sin autenticar; verificar con un test contra un servidor TCP local que reproduce un fixture.
- [x] 4.4 Implementar el `Scheduler`: selección por puerto (listas configurables), texto claro por puerto, semáforo de 8, timeout de 3 s, caché con TTL de 30 min/5 min y exclusiones (`--exclude`, `--no-private`, `--no-ssh`); verificar con tests que comprueban la reutilización de la caché, el límite de concurrencia, "no auditado" y "excluido".
- [x] 4.5 Implementar el nombre desde certificado (SAN/CN) cuando no hay nombre DNS/PTR, y el estado `desconocido` con motivo cuando el sondeo sin SNI falla; verificar con un test TLS local.
- [x] 4.6 Implementar el subcomando `probe HOST[:PORT]` (texto y `--json`, códigos de salida); verificar manualmente que `pqc-monitor probe cloudflare.com` muestra `X25519MLKEM768`, y con un test de código de salida para un host inválido.

## 5. Capacidad del cliente (`internal/clientcap`)

- [x] 5.1 Implementar la detección de binarios Go con `debug/buildinfo` (umbral Go 1.24, confianza media); verificar con un test que compila un binario Go de prueba en `TestMain` y lo detecta.
- [x] 5.2 Implementar la carga y fusión de `apps.json` (embebido + `--apps-db`, prioridad del usuario) y la comparación de versiones por segmentos; verificar con tests de comparación (`131.0.6778.85` ≥ `131`), de fusión y de esquema que exige `source` en cada entrada.
- [x] 5.3 Implementar `version_windows.go` (recurso de versión) y `version_darwin.go` (`Info.plist` del `.app` más externo); verificar en el CI de cada sistema contra un ejecutable conocido del runner (por ejemplo `notepad.exe` y `Safari.app`).
- [x] 5.4 Implementar la versión de OpenSSH mediante `-V` sobre la ruta exacta, sin ejecutar ningún otro binario; verificar con un test del parseo de la salida `OpenSSH_10.0p2, ...` y con una revisión de código que confirme que es el único `exec`.
- [x] 5.5 Poblar el `data/apps.json` inicial (Chrome, Edge, Firefox, Safari, OpenSSH y las que se confirmen), con versiones verificadas contra fuentes oficiales y el campo `verified`; verificar que pasa el test de esquema y que cada `source` se abre.
- [x] 5.6 Documentar en el README cómo contribuir entradas a `apps.json`; verificar que el ejemplo documentado pasa el test de esquema.

## 6. Store y servidor local (`internal/store`, `internal/server`)

- [x] 6.1 Implementar el `store` (D4): estado por `(app, host, puerto)`, recálculo de veredictos, agregación por app y bus de eventos con debounce de 500 ms; verificar con un test que 50 cambios en 100 ms producen un único evento.
- [x] 6.2 Implementar el middleware de seguridad (D10): loopback, `Host`, token de 128 bits con cookie `HttpOnly`/`SameSite=Strict`, validación de `Origin` en `POST`, CSP y sin CORS; verificar con tests HTTP que cubren todos los escenarios de `local-access-security` (401, 403 y rechazo de `POST` de otro origen).
- [x] 6.3 Implementar `GET /api/snapshot`, `GET /api/events` (SSE) y `POST /api/probe`; verificar con tests HTTP de forma de respuesta y con un cliente SSE de test que recibe un evento tras un cambio en el store.
- [x] 6.4 Implementar `GET /api/export?format=json|csv|md` con las columnas y secciones del spec; verificar con tests golden de los tres formatos a partir de un store sembrado.
- [x] 6.5 Integrar en `main`: flags del spec `cli` con validación y salida distinta de cero, puerto aleatorio, error claro si el puerto está ocupado, apertura del navegador por sistema y `--no-browser`; verificar con tests de parseo de flags y una ejecución manual.
- [x] 6.6 Completar el modo `--json` (espera a los sondeos hasta el timeout + 2 s) y `--version` con ldflags; verificar con un test de integración que ejecuta el binario y valida el JSON y el código de salida.

## 7. GUI (`web/static`)

- [x] 7.1 Crear el layout, el encabezado con tarjetas de resumen, las pestañas y el tema claro/oscuro con `prefers-color-scheme`; verificar abriendo la GUI con un store sembrado y comprobando ambos temas.
- [x] 7.2 Implementar la pestaña "Apps": orden por severidad, chip de capacidad del cliente con tooltip de la fuente, barra por veredicto, acción recomendada y panel lateral de detalle; verificar con datos sembrados que cubren todos los veredictos.
- [x] 7.3 Implementar la pestaña "Conexiones" con búsqueda y filtros; verificar manualmente los escenarios del filtro "solo sin PQC" y la búsqueda "github".
- [x] 7.4 Implementar las marcas de dato aproximado (`≈`, confianza media) y el botón "Probar con hostname…" que precarga la prueba manual; verificar con un destino `desconocido` sembrado.
- [x] 7.5 Implementar la pestaña "Probar host" con su historial de sesión; verificar probando `cloudflare.com` desde la GUI.
- [x] 7.6 Implementar la pestaña de ayuda (HNDL, PQC híbrida, qué mide y qué no, QUIC, leyenda de veredictos y advertencia sobre SSH `[preauth]`); verificar que el texto cubre cada punto del requisito "Ayuda integrada".
- [x] 7.7 Conectar SSE con reconexión y recarga del snapshot, el estado "pendiente" de los sondeos en curso y los botones de exportación; verificar que una conexión nueva del navegador aparece sin recargar y que, tras reiniciar la conexión SSE, los datos se recuperan.
- [x] 7.8 Añadir `github.com/wailsapp/wails/v2`, crear `wails.json` (sin Node) y el shell de escritorio `cmd/pqc-monitor/desktop.go` con ventana nativa, bindings `GetSnapshot`, `ProbeHost` y `SaveExport` (diálogo nativo de guardado) y emisión de eventos `snapshot` desde `store.Subscribe()`; verificar que `go build ./cmd/pqc-monitor` compila en macOS.
- [x] 7.9 Adaptar `web/static/app.js` para operar de forma nativa con los bindings/eventos de Wails (`window.go` y `window.runtime.EventsOn`) manteniendo fallback automático a HTTP/SSE cuando se ejecuta con `--web`; verificar que la UI funciona igual en ambos modos sin errores de consola.
- [x] 7.10 Actualizar `cmd/pqc-monitor/main.go` para que el modo por defecto abra la ventana nativa Wails y `--web` levante el servidor HTTP local, y generar el bundle `pqc-monitor.app` en macOS (con `Info.plist` e ícono); verificar abriendo `pqc-monitor.app` sin abrir ningún navegador y comprobando exportación con diálogo nativo y prueba manual.

## 8. Distribución

- [x] 8.1 Actualizar el workflow de release (`.github/workflows/release.yml`) y el CI a compilación nativa por SO (`macos-latest`, `windows-latest`, `ubuntu-latest`) generando `pqc-monitor.app` (macOS), `pqc-monitor.exe` sin consola (Windows) y binario Linux con `-ldflags` y `checksums.txt`; verificar la compilación local del bundle en macOS.
- [x] 8.2 Actualizar el README para la app de escritorio (instalación de `pqc-monitor.app`/`pqc-monitor.exe`, uso sin navegador, flag `--web`, capturas de la ventana nativa, limitaciones, advertencias de Gatekeeper/SmartScreen y nota sobre sondeos SSH); verificar que cada comando documentado se ejecuta tal como está escrito.

## 9. Verificación integral

- [ ] 9.1 Prueba de extremo a extremo en macOS, Windows y Linux: abrir un navegador moderno, una sesión `ssh` y una app Go, y comprobar que aparecen con el veredicto esperado y que la exportación Markdown es coherente con la GUI; registrar los resultados en el PR.
- [x] 9.2 Ejecutar `openspec validate add-pqc-monitor-mvp1 --strict` y comprobar que no hay errores ni advertencias.

## Workflow follow-up

- Archivar el change (`openspec archive add-pqc-monitor-mvp1`) una vez publicada la release `v0.1.0` y revisado el PR.
- Verificar que `openspec/specs/` contiene las 7 capabilities tras el archivo.
