# Design

## Context

Ver `proposal.md` para la motivación y el alcance. Actualmente:
- `internal/capture.Manager.Start()` abre directamente las fuentes de captura (`defaultOpenSources`) y, ante cualquier error, devuelve `CaptureStatus{State: "no-disponible", Reason, Instructions}` usando una cadena estática de `PermissionInstructions(runtime.GOOS)`.
- `web/static/app.js` muestra un modal estático de consentimiento antes de llamar a `SetCapture(true)` y solo cambia al modo `unavailable` tras un fallo real de `Start()`.
- `internal/capture` no utiliza CGO (portabilidad obligatoria en `internal/*`), solo depende de `std` y `golang.org/x/sys`, y toda la capa web es HTML/CSS/JS vanilla embebido con `embed.FS` y CSP `default-src 'self'`.
- La app soporta dos modos de ejecución de GUI: ventana nativa Wails (`DesktopApp` en `cmd/pqc-monitor/desktop.go`) y servidor HTTP local opcional `--web` (`internal/server/server.go`).

## Goals / Non-Goals

**Goals:**
- Proveer un diagnóstico previo (`CheckPreflight`) determinístico, rápido (< 200 ms), de solo lectura y sin elevación de privilegios para macOS, Linux y Windows.
- Separar la inspección del sistema operativo de la lógica de evaluación y generación de pasos de remediación para permitir pruebas unitarias exhaustivas de las reglas de los tres SO desde cualquier plataforma.
- Exponer el diagnóstico de forma simétrica en modo escritorio (Wails) y modo `--web` (HTTP protegido con el middleware existente).
- Ofrecer en el modal de captura un checklist claro, comandos copiables contextuales al entorno actual y re-verificación en caliente sin cerrar el modal.
- Documentar en la pestaña Ayuda que la captura pasiva solo observa handshakes nuevos y que reiniciar una aplicación suele hacer que pase a `observada`.

**Non-Goals:**
- No se ejecutarán comandos con `sudo`, AppleScript privilegiado, `pkexec` ni UAC desde `pqc-monitor`.
- No se añadirá control de ciclo de vida ni reinicio automático de aplicaciones de terceros desde el panel de Aplicaciones.
- No se abrirán ni mantendrán dispositivos de captura abiertos al arrancar la aplicación; el preflight solo corre bajo demanda cuando el usuario interactúa con el control de captura o consulta el endpoint.

## Decisions

### D1. Modelo de datos estructurado en `internal/model`
Se añaden en `internal/model/types.go` los tipos serializables a JSON compartidos entre `internal/capture`, `internal/server`, `DesktopApp` y el frontend:
- `PreflightCheckStatus` (`ok`, `warn`, `fail`)
- `PreflightCheck`: `{ id, label, status, detail }`
- `RemediationStep`: `{ title, detail, command?, url? }`
- `CapturePreflight`: `{ os, ready, summary, checks, steps, interfaces? }`

**Alternativa descartada:** enriquecer solo `CaptureStatus.Instructions` con texto plano multilínea. Se descartó porque impide renderizar un checklist por requisito, botones individuales de «Copiar» por comando y enlaces seguros sin parsear cadenas frágiles en JS.

### D2. Separación entre recolección de hechos del SO y evaluación pura en `internal/capture`
Cada plataforma tendrá un archivo con build tag (`preflight_darwin.go`, `preflight_linux.go`, `preflight_windows.go`, `preflight_other.go`) que recolecta hechos reales del SO en una estructura pequeña (por ejemplo `darwinPreflightFacts`, `linuxPreflightFacts`, `windowsPreflightFacts`), mientras que las funciones de evaluación pura (`evaluateDarwinPreflight`, `evaluateLinuxPreflight`, `evaluateWindowsPreflight`) viven en `preflight.go` (sin build tag).

- **Beneficio:** `go test ./internal/capture/...` ejecuta las pruebas de todos los escenarios de macOS, Linux y Windows en cualquier máquina y en todos los runners de CI, además de pruebas nativas por plataforma.
- **Integración con `Manager`:** `ManagerConfig` recibe un `PreflightFunc func() model.CapturePreflight` opcional (por defecto `CheckPreflight`) expuesto mediante `Manager.Preflight()`, permitiendo mocks determinísticos en `coordinator`, `DesktopApp` y `server`.

### D3. Criterios de diagnóstico por sistema operativo

#### macOS (`darwin`)
1. **Interfaces elegibles (`interfaces`)**: usa `EligibleInterfaces()`. Falla si no hay interfaces activas no-loopback con IP utilizable.
2. **Permisos de `/dev/bpf*` y ChmodBPF (`bpf_permissions`)**: inspecciona `/dev/bpf0` (`stat.Gid`, modo de lectura de grupo/otros), existencia del LaunchDaemon `/Library/LaunchDaemons/org.wireshark.ChmodBPF.plist` y resolución del grupo `access_bpf` (`user.LookupGroup("access_bpf")`).
3. **Pertenencia al grupo en sesión (`group_membership`)**: compara la pertenencia configurada del usuario actual (`user.Current().GroupIds()`, que consulta Directory Services) frente a los grupos activos del proceso en ejecución (`os.Getgroups()`). Esto permite detectar el caso frecuente en macOS donde el usuario ya se añadió a `access_bpf` pero aún no cerró sesión ni reinició.
4. **Apertura de lectura BPF (`bpf_open`)**: intenta `openAvailableBPFDevice()` y **cierra el descriptor inmediatamente** con `unix.Close(fd)`.
   - Si `bpf_open` tiene éxito y hay interfaces elegibles, `ready = true` (incluso si el usuario usa permisos personalizados o corre en un entorno sin ChmodBPF).
   - Si falla con `EACCES`/`EPERM`, se construyen pasos exactos según la causa:
     - Falta ChmodBPF / `access_bpf` → instalar `brew install --cask wireshark-chmodbpf` (o instalador de Wireshark) y reiniciar sesión.
     - Existe `access_bpf` pero el usuario no pertenece → `sudo dseditgroup -o edit -a <usuario> -t user access_bpf` y reiniciar sesión.
     - Usuario ya pertenece en configuración pero no en `os.Getgroups()` → indicar explícitamente que falta cerrar sesión y volver a entrar (o reiniciar el Mac) para que el grupo se active.
     - Si todos los `/dev/bpf*` están ocupados (`EBUSY`) → avisar y sugerir reintentar.

#### Linux (`linux`)
1. **Interfaces elegibles (`interfaces`)**: usa `EligibleInterfaces()`.
2. **Capacidad `CAP_NET_RAW` (`cap_net_raw`)**: lee `/proc/self/status`, extrae la máscara hexadecimal `CapEff:` y comprueba el bit 13 (`CAP_NET_RAW`).
3. **Sonda rápida `AF_PACKET` (`af_packet`)**: intenta abrir `unix.Socket(AF_PACKET, SOCK_DGRAM|SOCK_CLOEXEC, htons(ETH_P_ALL))` y lo cierra inmediatamente. Esto confirma que seccomp/LSM/namespace no bloquean la apertura.
4. **Contexto de entorno (opcional `warn`)**: detecta contenedores (`/.dockerenv`, `/run/.containerenv`) o Flatpak (`/.flatpak-info`) para añadir una nota orientativa si falla el permiso.
5. **Remediación exacta**: resuelve la ruta real del binario con `os.Executable()` + `filepath.EvalSymlinks()` y genera el comando `sudo setcap cap_net_raw+ep '<ruta_real>'`, evitando `$(which pqc-monitor)` cuando el binario no está en `$PATH`.

#### Windows (`windows`)
1. **Instalación de Npcap (`npcap_installed`)**: comprueba la presencia y carga de `%SystemRoot%\System32\Npcap\wpcap.dll` mediante `loadWpcap()`.
2. **Acceso sin privilegios a adaptadores (`npcap_access`)**: ejecuta `pcap_findalldevs` y realiza una apertura/cierre rápido (`pcap_open_live` + `pcap_close`) sobre el primer adaptador no-loopback elegible.
   - Si falta `wpcap.dll` → pasos para descargar e instalar Npcap (`https://npcap.com`) desmarcando *"Restrict Npcap driver's access to Administrators only"*.
   - Si `wpcap.dll` existe pero falla la enumeración o apertura → pasos para comprobar el servicio `npcap` (`sc query npcap`) o reinstalar Npcap desmarcando la restricción a administradores.

### D4. Flujo de interacción en la GUI (`web/static/`)
- **Endpoint y binding**:
  - Escritorio: `DesktopApp.CheckCaptureReadiness() model.CapturePreflight`
  - Web (`--web`): `GET /api/capture/preflight` (protegido por `securityMiddleware`, solo GET autenticado).
- **Modal unificado de captura (`#capture-modal`)**:
  - Al pulsar «Activar captura» o «Ver permisos», el frontend consulta `CheckCaptureReadiness()` / `GET /api/capture/preflight`.
  - Si `ready === true`:
    - Si aún no hubo consentimiento en la sesión, abre el modal con el aviso de privacidad/alcance, el checklist compacto de requisitos en verde y el botón primario «Entiendo, activar captura».
    - Si ya hubo consentimiento y el usuario pulsó «Activar captura» desde la barra superior, activa directamente (si `SetCapture(true)` fallase por una condición transitoria posterior, vuelve a abrir el modal con el preflight actualizado).
  - Si `ready === false`:
    - Abre el modal en modo diagnóstico: muestra el resumen, la lista de comprobaciones con insignias visuales (`✓`, `!`, `✕`), y la lista de pasos de remediación donde cada comando tiene su propio botón «Copiar» (reutilizando `copyTextToClipboard` y cumpliendo estrictamente la CSP `default-src 'self'` sin scripts inline).
    - El botón secundario es «Cerrar» y el botón primario es «Verificar de nuevo», que vuelve a ejecutar el preflight sin cerrar el modal. Si pasa a `ready === true`, actualiza el modal y habilita la activación directa.
- **Pestaña Ayuda**:
  - En el bloque «Qué mide esta herramienta y qué NO mide» se añade una explicación clara de que la captura pasiva solo observa handshakes nuevos: las aplicaciones que ya tenían conexiones abiertas al activar la captura siguen apareciendo como `estimada` (`Protegida (probable)`), y reiniciar la aplicación normalmente genera nuevos handshakes y permite marcarla como `observada` (`Protegida (confirmada)`).
  - En el bloque «Cómo conceder permiso de captura por sistema operativo» se alinean las instrucciones de macOS (mencionando *ChmodBPF* y reinicio de sesión), Linux (ruta del binario) y Windows (Npcap sin restricción).

## Risks / Trade-offs

- **[Falso negativo si el usuario añade permisos en macOS sin reiniciar `pqc-monitor`]** → En macOS/Unix los grupos suplementarios de un proceso ya iniciado no cambian al editar `access_bpf` hasta reiniciar sesión y relanzar el proceso; el diagnóstico lo detecta comparando `GroupIds()` vs `os.Getgroups()` y advierte explícitamente que es necesario cerrar sesión y volver a abrir la app.
- **[Apertura momentánea de `/dev/bpf*` o `AF_PACKET` durante preflight]** → El descriptor/handle se cierra en la misma función antes de retornar y solo se ejecuta cuando el usuario pulsa el botón de captura o consulta explícitamente el endpoint; nunca al arrancar la app, preservando el requisito de no abrir dispositivos de captura por defecto.
- **[Cambios de red entre preflight y `Start()`]** → Si una interfaz se desconecta justo después de un preflight exitoso, `Manager.Start()` sigue manejando el error y transicionando a `no-disponible`, y la GUI reabre el modal con el diagnóstico actualizado.
- **[Escape de rutas con espacios en Linux]** → La ruta devuelta por `os.Executable()` se entrecomilla de forma segura para shell POSIX (comillas simples con escape si aplica) para evitar comandos rotos al copiar y pegar.
