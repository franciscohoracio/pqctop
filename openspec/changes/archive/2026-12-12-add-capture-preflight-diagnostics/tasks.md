# Tasks

## 1. Modelo y motor de diagnóstico previo (`internal/model` e `internal/capture`)

- [x] 1.1 Añadir en `internal/model/types.go` los tipos `PreflightCheckStatus`, `PreflightCheck`, `RemediationStep` y `CapturePreflight` con etiquetas JSON consistentes y verificar su serialización en `internal/model/types_test.go` mediante `go test ./internal/model/...`
- [x] 1.2 Implementar en `internal/capture/preflight.go` las funciones puras de evaluación (`evaluateDarwinPreflight`, `evaluateLinuxPreflight`, `evaluateWindowsPreflight`, `evaluateUnsupportedPreflight`), helpers de parseo de `CapEff` y escapado POSIX de rutas, y conectar `Manager.Preflight()` / `ManagerConfig.PreflightFunc`; verificar todos los escenarios de macOS, Linux, Windows y SO no soportado con pruebas unitarias en `internal/capture/preflight_test.go` (`go test ./internal/capture/...`)
- [x] 1.3 Implementar los recolectores de hechos de solo lectura por plataforma en `internal/capture/preflight_darwin.go`, `internal/capture/preflight_linux.go`, `internal/capture/preflight_windows.go` y `internal/capture/preflight_other.go`, garantizando el cierre inmediato de cualquier descriptor/handle de prueba y sin elevación de privilegios; verificar compilación cruzada (`GOOS=darwin`, `GOOS=linux`, `GOOS=windows`) con `CGO_ENABLED=0 go build ./internal/capture/...` y pruebas en el host actual con `go test ./internal/capture/...`

## 2. Exposición en coordinador, escritorio Wails y servidor HTTP local

- [x] 2.1 Añadir `CheckCaptureReadiness() model.CapturePreflight` en `cmd/pqc-monitor/coordinator.go` y en `DesktopApp` (`cmd/pqc-monitor/desktop.go`) delegando en `capture.Manager.Preflight()`, y añadir pruebas unitarias en `cmd/pqc-monitor/desktop_test.go` verificando respuestas `ready: true` y `ready: false` (`go test ./cmd/pqc-monitor/...`)
- [x] 2.2 Añadir el callback `CheckCaptureReadiness func() model.CapturePreflight` en `internal/server/server.go`, exponer `GET /api/capture/preflight` protegido por `securityMiddleware`, conectarlo en `cmd/pqc-monitor/main.go`, y verificar con pruebas en `internal/server/server_test.go` que responde HTTP 200 con token válido y HTTP 401 sin token (`go test ./internal/server/...`)

## 3. Interfaz interactiva de preflight y ayuda integrada (`web/static`)

- [x] 3.1 Actualizar `web/static/app.js` y `web/static/styles.css` para consultar `CheckCaptureReadiness()` / `GET /api/capture/preflight` al pulsar «Activar captura» o «Ver permisos», mostrar en `#capture-modal` el checklist de comprobaciones (`ok`, `warn`, `fail`), pasos de remediación con botones individuales «Copiar» y botón «Verificar de nuevo» que reevalúa sin cerrar el modal y permite activar directamente al estar listo; verificar que `go test ./web/...` pasa y no se introducen scripts inline incompatibles con CSP
- [x] 3.2 Actualizar la pestaña Ayuda en `web/static/index.html` para explicar explícitamente que la captura pasiva solo observa handshakes nuevos y que reiniciar una aplicación que ya tenía conexiones abiertas normalmente genera nuevos handshakes y la marca como `observada` (`Protegida (confirmada)`), además de alinear las instrucciones por SO (*ChmodBPF* en macOS, ruta del binario en Linux, Npcap sin restricción en Windows); verificar la integridad de los assets embebidos con `go test ./web/...`

## 4. Verificación integral

- [x] 4.1 Ejecutar la suite completa `go test ./...` y `go vet ./...`, y validar el flujo completo en macOS comprobando el preflight real y el comportamiento del modal y la pestaña Ayuda
