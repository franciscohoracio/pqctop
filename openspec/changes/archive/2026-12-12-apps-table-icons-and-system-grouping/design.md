# Design

## Context

Ver `proposal.md` (sección *Why*) para la motivación y `specs/monitor-ui/spec.md` para los requisitos observables.

Actualmente:
- `internal/model.AppSummary` ([types.go](file:///Users/framos/DevOps/pqctop/internal/model/types.go)) expone `AppName`, `Executable`, `Client`, `DestinationCount`, `WorstVerdict`, `VerdictCounts` y `Action`, y `AggregateApps` ([summary.go](file:///Users/framos/DevOps/pqctop/internal/model/summary.go)) devuelve todas las entradas en una lista plana ordenada por severidad.
- La vista de aplicaciones en [app.js](file:///Users/framos/DevOps/pqctop/web/static/app.js) renderiza `app.executable` directamente debajo de `app.app_name` dentro de la primera columna de `.data-table`, sin restricción de ancho ni truncado en [styles.css](file:///Users/framos/DevOps/pqctop/web/static/styles.css).
- El servidor HTTP local aplica `Content-Security-Policy: default-src 'self'` ([security.go](file:///Users/framos/DevOps/pqctop/internal/server/security.go)), verificado además por [web/embed_test.go](file:///Users/framos/DevOps/pqctop/web/embed_test.go), que prohíbe `style=`, `<style>`, handlers inline y bloquea `data:` URIs en imágenes.
- El proyecto no usa Node ni bundler de frontend: todo vive en HTML/CSS/JS vanilla embebido con `embed.FS` y probado con `go test ./...`.

## Goals / Non-Goals

**Goals:**
- Evitar cualquier desbordamiento horizontal o deformación vertical de la tabla de aplicaciones ante rutas o nombres de proceso arbitrariamente largos, incluso cuando el panel lateral de detalle está abierto (`.apps-layout.with-detail`).
- Proveer iconos universales nítidos en macOS, Windows y Linux sin código nativo por SO, sin peticiones de red y cumpliendo estrictamente `CSP: default-src 'self'`.
- Clasificar componentes del sistema operativo en Go puro (`internal/model`) para poder cubrir macOS, Windows y Linux con pruebas unitarias determinísticas, manteniendo intacto el orden base de `AggregateApps` y las métricas de `Summary`.
- Mantener la ruta completa del ejecutable accesible a un clic dentro del panel de detalle, con soporte de copiado al portapapeles.

**Non-Goals:**
- Extraer iconos nativos del sistema operativo (`.icns` en macOS, recursos PE en Windows o `.desktop` en Linux).
- Ocultar o excluir componentes del sistema de las métricas de resumen (`AppsSeen`, `CoveragePercent`, etc.) o de los reportes/exportaciones existentes.
- Modificar el esquema de columnas de la pestaña *Conexiones* ni introducir dependencias externas o tooling de Node.

## Decisions

### 1. Clasificación de componentes del sistema en `internal/model` (`IsSystem bool`)
- **Decisión:** Añadir `IsSystem bool` (`json:"is_system,omitempty"`) a `model.AppSummary` y una función pura `IsSystemComponent(appName, executable string) bool` en un archivo nuevo `internal/model/system_app.go`, invocada desde `AggregateApps`.
- **Por qué:** Al vivir en Go puro sin `runtime.GOOS` (evalúa patrones normalizados de macOS, Windows y Linux independientemente del host), toda la matriz multiplataforma se valida directamente con `go test ./internal/model/...` en cualquier máquina y CI. Además, `AggregateApps` conserva su ordenación actual por severidad para no romper pruebas ni consumidores JSON/Markdown; el frontend solo particiona `apps` en dos arreglos (`userApps` y `systemApps`) preservando el orden que ya viene del backend.
- **Alternativa considerada:** Clasificar únicamente en JavaScript (`app.js`). Descartada porque no hay runner de pruebas JS en el repositorio y las reglas multiplataforma serían más frágiles de mantener sin tests unitarios.
- **Reglas de clasificación (en orden de prioridad):**
  1. **Exclusiones explícitas de usuario (siempre `false`):** Aplicaciones interactivas o herramientas de usuario que pueden residir en rutas del sistema o bundles de Apple: `safari`, `ssh` / `ssh.exe` / `openssh`, `curl` / `curl.exe`, `git` / `git.exe`, `scp`, `sftp`, `rsync`, `python*`, `node`, `go`, `brew`, `google chrome*`, `microsoft edge*`, `firefox*`, `brave*`, `arc`, `opera`, `vivaldi`, `code` / `visual studio code`, `slack`, `discord`, `zoom*`, `teams*`.
  2. **Nombres / prefijos de sistema (`true`):**
     - macOS: `com.apple.*`, sufijo `.xpc`, daemons conocidos (`trustd`, `nsurlsessiond`, `cloudd`, `apsd`, `mdnsresponder`, `rapportd`, `identityservicesd`, `softwareupdated`, `parsecd`, `geod`, `locationd`, `symptomsd`, `timed`, `ocspd`, `securityd`, `akd`, `bird`, `callservicesd`, `imagent`, `networkserviceproxy`, `neagent`, `nesessionmanager`, `configd`, `airportd`, `bluetoothd`, `coreaudiod`, `sharingd`, `siriknowledged`, `assistantd`, `weatherd`).
     - Windows: `svchost.exe`, `lsass.exe`, `services.exe`, `wininit.exe`, `csrss.exe`, `smss.exe`, `spoolsv.exe`, `searchhost.exe`, `searchindexer.exe`, `runtimebroker.exe`, `wmiprvse.exe`, `msmpeng.exe`, `nissrv.exe`, `smartscreen.exe`, `backgroundtaskhost.exe`, `taskhostw.exe`, `sihost.exe`, `dashost.exe`, `dllhost.exe`, `system`, `ntoskrnl.exe`.
     - Linux: prefijo `systemd-`, `networkmanager`, `avahi-daemon`, `wpa_supplicant`, `dbus-daemon`, `dbus-broker`, `packagekitd`, `snapd`, `polkitd`, `udisksd`, `rsyslogd`, `cron`, `crond`, `dhclient`, `dhcpcd`, `chronyd`, `ntpd`, `fwupd`, `unattended-upgr`, `apt-helper`.
  3. **Rutas de sistema (normalizando `\` → `/` y minúsculas) (`true`):**
     - macOS: `/system/`, `/usr/libexec/`, `/usr/sbin/`, `/sbin/`, `/library/apple/`.
     - Windows: `/windows/system32/`, `/windows/syswow64/`, `/windows/systemapps/`, `/windows/servicing/`, `/programdata/microsoft/windows defender/`.
     - Linux: `/usr/libexec/`, `/usr/lib/systemd/`, `/lib/systemd/`, `/usr/sbin/`, `/sbin/`.
  4. **Fallback:** `false` (tratado como aplicación de usuario para no esconder procesos desconocidos del usuario en el bloque inferior).

### 2. Iconos universales SVG vía DOM (CSP-safe)
- **Decisión:** Crear un módulo de helpers en `web/static/app.js` que construya elementos `<svg>` con `document.createElementNS("http://www.w3.org/2000/svg", ...)` y clases CSS definidas en `web/static/styles.css` (sin `innerHTML`, sin `style=`, sin `data:` URIs).
- **Resolución en 3 niveles:**
  1. **Apps conocidas:** Glifos SVG vectoriales simples (24×24, `viewBox="0 0 24 24"`) con paleta de clase CSS dedicada para las apps de `data/apps.json` y populares frecuentes (Chrome, Edge, Firefox, Safari, OpenSSH, VS Code, Slack, Discord, Docker, Git, curl).
  2. **Categoría automática:**
     - `is_system === true` → icono de sistema (chip/engranaje en tono neutro `.app-icon-system`).
     - Navegador / WebView (`browser`, `webkit`, `chromium`, `brave`, `arc`, `vivaldi`, `opera`) → icono de globo/navegador (`.app-icon-browser`).
     - CLI / Terminal / Runtime (`ssh`, `curl`, `wget`, `git`, `python`, `node`, `go`, `ruby`, `java`, `npm`, `cargo`, `brew`, `nc`, `telnet`, `openssl`) → icono de terminal `>_` (`.app-icon-cli`).
  3. **Monograma determinístico:** Contenedor cuadrado redondeado (28×28 px) con 1–2 iniciales derivadas del `app_name` y una de 8 clases de color predefinidas (`.app-avatar-0` … `.app-avatar-7`) seleccionadas mediante un hash determinístico (FNV-1a / DJB2 sobre el nombre en minúsculas), con contraste validado tanto en tema claro como en tema oscuro.
- **Alternativa considerada:** `<img src="data:image/svg+xml,...">` o estilos inline `style="background:..."`. Descartadas porque violan `Content-Security-Policy: default-src 'self'` y fallan `TestStaticAssetsEmbeddedAndCSPCompliant`.

### 3. Control de ancho y estabilidad visual de la tabla de aplicaciones
- **Decisión:**
  - En la celda de aplicación (`td.app-cell`), renderizar un contenedor flex horizontal (`.app-identity`) con: icono fijo (`flex: 0 0 28px`), nombre truncable (`.app-name` con `overflow: hidden; text-overflow: ellipsis; white-space: nowrap; max-width: 240px;` y `title` con el nombre completo) y, solo si `app.is_system`, un badge compacto `.sys-tag` (`Sistema`).
  - No renderizar `app.executable` en la tabla.
  - Cuando `.apps-layout.with-detail` está activo (panel lateral abierto), reducir ligeramente el `max-width` de `.app-name` (p. ej. `180px`) y dar anchos mínimos razonables a columnas numéricas/cortas (`Versión`, `Destinos`, `Distribución`, `Peor veredicto`) y `min-width` + `max-width` sensato a `Acción recomendada` para que ninguna columna se aplaste a 1 carácter por línea.

### 4. Bloque colapsable de Componentes del sistema
- **Decisión:**
  - Mantener un estado de UI `state.systemAppsCollapsed = false` (expandido por defecto para no ocultar hallazgos de riesgo, colapsable con 1 clic y persistido en memoria durante la sesión).
  - En `renderApps()`, renderizar primero las filas de `userApps`. Si `systemApps.length > 0`, insertar una fila divisoria `<tr class="group-divider-row">` con un `<td colspan="7">` que contiene un `<button type="button" class="group-toggle" aria-expanded="...">` mostrando un chevron, el texto `Componentes del sistema` y el contador (`systemApps.length`). Cuando no está colapsado, se renderizan debajo las filas de `systemApps` (ya ordenadas por riesgo).
  - Si `userApps.length === 0` y solo hay componentes del sistema, mostrar igualmente el separador (siempre expandido o visible) para que el usuario entienda de inmediato que los procesos observados son del sistema.
  - Si el usuario selecciona un componente del sistema y luego colapsa el grupo, el panel de detalle permanece funcional sin romperse.

### 5. Panel lateral de detalle mejorado (`#app-detail`)
- **Decisión:**
  - Reemplazar la línea plana `#detail-meta` que concatenaba todo con `·` por una cabecera y ficha compacta estructurada:
    - En la cabecera: icono universal de la app + título (`app.app_name`) + badge `Sistema` si aplica + subtítulo breve (versión y fuente de capacidad).
    - Bloque de ruta del ejecutable (`.detail-path-box`, solo si `app.executable` existe): etiqueta `Ejecutable`, ruta completa en fuente monoespaciada con `word-break: break-all` dentro de un contenedor legible y botón `Copiar` (usa `navigator.clipboard.writeText` con feedback temporal `Copiado ✓` y fallback silencioso si el webview restringe portapapeles).
    - Debajo, la lista de tarjetas de destinos existente (`#detail-list`) sin cambios de contrato.

## Risks / Trade-offs

- **[Dos binarios distintos con el mismo `app_name`]** → Sin mostrar la ruta en la tabla, podrían verse dos filas con el mismo nombre (ej. dos instalaciones de `python` o `ssh`). *Mitigación:* Añadir el `title` del contenedor de la celda con `app.executable` cuando exista (o mostrar un sufijo corto solo en caso de colisión de `app_name` en el snapshot actual) y mostrar siempre la ruta completa al hacer clic en el panel de detalle.
- **[Falsos positivos en clasificación de sistema]** → Una herramienta de usuario instalada en `/usr/sbin` o con nombre similar a un daemon podría acabar abajo. *Mitigación:* Mantener lista explícita de exclusiones de herramientas de usuario primero, usar `false` por defecto ante la duda, y dejar el bloque inferior expandido por defecto para que nada desaparezca de la vista.
- **[Portapapeles en webview Wails / contexto HTTP]** → `navigator.clipboard.writeText` puede fallar en algunos entornos sin permiso explícito. *Mitigación:* Capturar el rechazo de promesa y aplicar fallback con `<textarea>` temporal + `document.execCommand("copy")` antes de mostrar error o restaurar el texto del botón.
- **[Compatibilidad con el cambio activo `add-quic-passive-capture-cbom`]** → Ese cambio no modifica `Requirement: Vista por aplicación` ni `AppSummary.IsSystem`; el delta de `monitor-ui` se mantiene independiente y limpio para merge/archive sin conflictos.
