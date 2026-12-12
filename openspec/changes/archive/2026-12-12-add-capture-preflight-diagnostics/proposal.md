# Proposal

## Why

Actualmente la captura pasiva en `pqc-monitor` valida los requisitos del sistema operativo de forma reactiva: el usuario confirma el modal de consentimiento, intenta iniciar la captura y, si falta algún permiso o componente, recibe una sola línea genérica de instrucciones que a menudo no refleja la causa real (por ejemplo, en macOS sugiere añadir el usuario a `access_bpf` aunque *ChmodBPF* no esté instalado ni el grupo exista, en Linux usa `$(which pqc-monitor)` aunque el binario no esté en `$PATH`, y en Windows no distingue entre Npcap ausente, servicio detenido o restringido a administradores). Además, tras activar la captura, las aplicaciones que ya tenían conexiones establecidas permanecen con evidencia `estimada` (`Protegida (probable)`), lo que confunde a los usuarios porque la ayuda aún no aclara que reiniciar la app suele provocar un nuevo handshake observable.

## What Changes

- **Diagnóstico previo (*preflight*) por sistema operativo sin elevación**: añadir un verificador de solo lectura en `internal/capture` que evalúe paso a paso los requisitos del SO actual antes (y cuando falle) de iniciar la captura:
  - **macOS (`darwin`)**: comprobar interfaces de red activas elegibles, existencia y permisos de `/dev/bpf*`, presencia del grupo `access_bpf` y de *ChmodBPF*, pertenencia del usuario al grupo (configurada y activa en la sesión actual) y apertura de lectura de prueba sobre un dispositivo BPF.
  - **Linux**: comprobar interfaces elegibles, presencia de `CAP_NET_RAW` efectiva en `/proc/self/status`, entorno restringido si aplica, y generar el comando `setcap` usando la ruta real del binario actual (`os.Executable()`).
  - **Windows**: comprobar presencia de `wpcap.dll` (Npcap instalado), estado del driver/servicio y acceso de usuario sin privilegios frente al modo restringido a administradores.
  - **Otros SO**: reportar soporte no disponible con explicación clara.
- **API local y binding de escritorio para preflight**: exponer `CheckCaptureReadiness()` en `DesktopApp` (Wails) y `GET /api/capture/preflight` en el servidor HTTP local (`--web`), devolviendo un reporte estructurado (`CapturePreflight`) con estado global, lista de comprobaciones (`ok`, `warn`, `fail`), diagnóstico específico y pasos de solución con comandos copiables.
- **Flujo guiado de activación y re-verificación en la GUI**: al pulsar «Activar captura» (o «Ver permisos»), ejecutar el diagnóstico previo e integrar en el modal de captura un checklist claro de requisitos del SO, los comandos exactos copiables con un clic y un botón «Verificar de nuevo» para comprobar los cambios sin cerrar la app ni ejecutar comandos privilegiados.
- **Guía de captura y reinicio de apps en la pestaña Ayuda**: ampliar la sección de ayuda integrada para explicar que la captura pasiva solo observa handshakes nuevos y que reiniciar una aplicación que ya tenía conexiones abiertas normalmente genera nuevos handshakes y la marca como `observada` (`Protegida (confirmada)`).

## Capabilities

### New Capabilities
- `capture-preflight`: Diagnóstico de solo lectura de requisitos del sistema operativo para captura pasiva de handshakes, con comprobaciones detalladas por plataforma, comandos de remediación exactos para el entorno actual y soporte de re-verificación sin elevación de privilegios.

### Modified Capabilities
- `monitor-ui`: Integrar la validación previa de requisitos y guía interactiva con comandos copiables y re-verificación en el flujo de captura pasiva, y añadir en la ayuda integrada la explicación sobre conexiones preexistentes y cómo reiniciar una app normalmente la marca como observada.

## Impact

- **Código afectado**:
  - `internal/model`: nuevos tipos estructurados para el diagnóstico previo (`CapturePreflight`, `PreflightCheck`, `RemediationStep`).
  - `internal/capture`: verificadores por SO (`preflight_darwin.go`, `preflight_linux.go`, `preflight_windows.go`, `preflight_other.go`) y helpers comunes (`preflight.go`) portables sin CGO, con pruebas unitarias por plataforma.
  - `internal/server`: nuevo endpoint `GET /api/capture/preflight` protegido por el middleware de seguridad existente.
  - `cmd/pqc-monitor`: método `CheckCaptureReadiness()` en `DesktopApp`, cableado en `coordinator` y `main.go`.
  - `web/static`: actualización de `index.html`, `app.js` y `styles.css` para el modal interactivo de diagnóstico/permisos con botones de copia y re-verificación, y nota en la pestaña Ayuda.
- **Dependencias**: sin nuevas dependencias externas (solo stdlib y `golang.org/x/sys` ya presente en `go.mod`).
- **Seguridad y privacidad**: mantiene intacto el principio de cero elevación de privilegios; todas las comprobaciones son de solo lectura y nunca ejecutan comandos administrativos ni modifican el sistema.
- **Fuera de alcance**: no se incluye ejecución automática de comandos con `sudo`/UAC ni reinicio automático de aplicaciones de terceros desde el panel de aplicaciones.
