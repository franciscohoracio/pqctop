# pqc-monitor

Aplicación de escritorio open source (Apache-2.0) multiplataforma (**macOS, Windows y Linux**), sin permisos de administrador, que muestra en su propia ventana nativa qué aplicaciones de tu equipo están protegidas con **criptografía post-cuántica (PQC)** frente a ataques *harvest now, decrypt later* (HNDL) y qué acción tomar con cada una.

![Vista de aplicaciones de pqc-monitor](docs/screenshots/gui-apps.png)

## Qué hace

- Se abre como **aplicación de escritorio nativa** (Wails v2 sobre el webview del sistema operativo: `WKWebView`, `WebView2`, `WebKitGTK`), sin abrir tu navegador ni exponer puertos TCP locales.
- Descubre conexiones salientes **TCP** y **QUIC/HTTP3 (UDP)** (sockets UDP conectados en macOS y Linux; vía captura pasiva en Windows) y las atribuye a su aplicación y PID, conservando un historial durante la sesión.
- Sondea activamente los servidores **TLS**, **QUIC v1** y **SSH** de esos destinos para detectar soporte de intercambio de claves híbrido post-cuántico (como `X25519MLKEM768` o `mlkem768x25519-sha256`), y marca por puerto los protocolos en texto claro.
- Ofrece un modo opcional de **captura pasiva de metadatos de handshake y DNS** (`--capture` o interruptor en la GUI, desactivado por defecto), en memoria y sin elevación de privilegios, para confirmar el grupo/KEX realmente negociado (`observada`), obtener el SNI real, nombrar destinos a partir de las respuestas DNS sin cifrar y detectar posibles *downgrades*.
- Estima la capacidad PQC de las aplicaciones locales (binarios Go vía `debug/buildinfo` separando versión de la app y runtime, apps Electron por su versión incluida, cliente OpenSSH vía `-V` y base de conocimiento embebida `data/apps.json` con Brave y Opera), priorizando la capacidad observada cuando la captura está activa.
- Combina ambos lados en un veredicto accionable con evidencia (`protegida`, `posible-downgrade`, `actualiza-app`, `servidor-listo`, `sin-pqc-proveedor`, `legacy`, `sin-cifrar` o `indeterminado`), con hallazgos por app y responsable (`usuario`, `proveedor`, `verificar`), causa y siguiente paso de cada conexión indeterminada, prueba manual aplicable a un destino de la sesión, y exportación nativa a **JSON**, **CSV**, **Markdown** y **CBOM CycloneDX 1.6 (`.cdx.json`)**, modo servidor web opcional (`--web`) y CLI para CI (`--json`, `--cbom`, `--fail-on`, `--duration`, `probe`).
- Funciona completamente en local: sin telemetría, sin MITM y sin guardar paquetes en disco.

## Capturas

**Detalle de una aplicación:** ruta del ejecutable, versión de la app separada de su runtime, fuente de la capacidad (como enlace cuando es una URL), hallazgos agrupados por responsable («Puedes arreglarlo tú», «Depende del proveedor», «Por verificar») y destinos agrupados por nombre con su peor veredicto, transporte, protocolo, grupo/KEX, evidencia, vencimiento del certificado y acción recomendada.

![Panel de detalle de una aplicación con sus destinos](docs/screenshots/gui-app-detail.png)

**Conexiones:** una fila por conexión con transporte (TCP/QUIC), protocolo, grupo KEX negociado, certificado o banner, estado del servidor y del cliente, veredicto y filtros rápidos (sin PQC, protegidas, actualiza la app, posible downgrade e indeterminadas). Cada conexión indeterminada indica su causa y su siguiente paso, y las tarjetas de resumen abren directamente la vista filtrada. Bajo las tarjetas se muestra la línea de procedencia de la sesión.

![Vista de conexiones con transporte, KEX y veredicto](docs/screenshots/gui-connections.png)

**Probar host:** sondeo bajo demanda de cualquier `host[:puerto]` por TLS, SSH o QUIC, con historial de la sesión. Al abrirlo desde una conexión indeterminada se puede aplicar el resultado al destino de origen (o cancelar la asociación); la prueba se conecta a la IP y puerto de la conexión y envía el nombre indicado como SNI.

![Prueba manual de api.example.com aplicada al destino 203.0.113.10:443, que negocia X25519MLKEM768](docs/screenshots/gui-probe.png)

**Activar captura pasiva:** diagnóstico de requisitos de solo lectura (sin pedir privilegios) y explicación de qué metadatos se leen antes de pedir tu consentimiento. Si falta algo (por ejemplo Npcap en Windows o el grupo `access_bpf` en macOS), muestra los pasos para habilitarlo.

![Diagnóstico previo a la captura pasiva en macOS](docs/screenshots/gui-capture-preflight.png)

## Instalación

### Desde Releases (paquetes precompilados)

Descarga el paquete de tu sistema desde GitHub Releases (`pqc-monitor.app` para macOS, `pqc-monitor.exe` para Windows o `pqc-monitor` para Linux; Windows y Linux en `amd64` y `arm64`) junto con `checksums.txt`, y verifica el hash antes de abrirlo:

```bash
# macOS / Linux (con checksums.txt descargado junto al paquete)
shasum -a 256 -c checksums.txt --ignore-missing
```

**Linux — requiere WebKitGTK 4.1:** el binario usa la biblioteca WebKitGTK del sistema, que no viene incluida en el paquete. En Debian (comprobado en Debian 13 `arm64`) y Ubuntu instálala con:

```bash
sudo apt update && sudo apt install -y libwebkit2gtk-4.1-0
```

> Si al abrirlo aparece `error while loading shared libraries: libwebkit2gtk-4.1.so.0`, falta esta biblioteca. También la necesitan los modos sin ventana (`--web`, `--json`, `--cbom` y `probe`), porque es el mismo binario. Los paquetes `-dev` solo hacen falta para compilar.
>
> Los binarios se compilan en una versión reciente de Ubuntu. Si tu distribución es más antigua y aparece ``version `GLIBC_2.xx' not found``, compila desde el código fuente.

**macOS — instalación sin cuenta de Apple Developer (coste 0):** el proyecto no paga firma ni notarización. El bundle se firma en modo *ad-hoc* y se instala sin cuarentena con:

```bash
# Descarga la última release con curl (no aplica cuarentena), verifica SHA-256,
# firma ad-hoc e instala en /Applications
./scripts/install-macos.sh
# versión concreta u otra carpeta destino:
VERSION=v0.2.0 DEST=~/Applications ./scripts/install-macos.sh
```

Si ya descargaste el `.zip` desde el navegador:

```bash
ditto -x -k pqc-monitor_vX.Y.Z_darwin_arm64.zip .
xattr -dr com.apple.quarantine pqc-monitor.app
codesign --force --deep --sign - pqc-monitor.app
open pqc-monitor.app
```

> Si macOS muestra **“pqc-monitor.app” está dañado y no se puede abrir**, ese diálogo no ofrece “Abrir”: pulsa **Cancelar** y ejecuta los comandos anteriores. La firma ad-hoc deja el bundle válido sin certificado de pago.

### Compilar desde el código fuente (requiere Go ≥ 1.26 y compilador C/CGO del SO)

No requiere Node.js ni npm (la interfaz vanilla `web/static` se embebe con `embed.FS`).

* **macOS** (genera el bundle `dist/pqc-monitor.app` con ícono):
  ```bash
  ./scripts/build-macos-app.sh
  open dist/pqc-monitor.app
  ```
* **Windows** (ventana sin consola):
  ```powershell
  go build -tags desktop,production -trimpath -ldflags "-H windowsgui -s -w" -o dist/pqc-monitor.exe ./cmd/pqc-monitor
  ```
* **Linux** (requiere `libgtk-3-dev` y `libwebkit2gtk-4.1-dev`):
  ```bash
  go build -tags desktop,production,webkit2_41 -trimpath -ldflags "-s -w" -o dist/pqc-monitor ./cmd/pqc-monitor
  ```

### Avisos de Gatekeeper (macOS) y de bloqueo en Windows

Los binarios de release no están notarizados (eso requiere cuenta de pago), pero el bundle de macOS sí se firma en modo **ad-hoc** —gratis— al compilarlo o instalarlo, así que macOS no lo marca como “dañado”. En Windows no hay firma Authenticode (con checksums SHA-256):

- **macOS (Gatekeeper):** lo más simple es instalar con `scripts/install-macos.sh`, que descarga sin cuarentena, verifica el SHA-256 y firma el bundle. Si abres el `.app` descargado por el navegador sin ese paso, macOS pedirá confirmación: **Ajustes del Sistema → Privacidad y seguridad → “Abrir de todos modos”** (una sola vez). Como alternativa manual:
  ```bash
  xattr -dr com.apple.quarantine pqc-monitor.app
  codesign --force --deep --sign - pqc-monitor.app
  ```
- **Windows:** el `.exe` no lleva firma Authenticode, así que Windows puede bloquearlo de varias formas; consulta la tabla siguiente. La firma con SignPath ya está preparada en el workflow de release y se activará cuando se apruebe la solicitud (ver [Política de firma de código](#política-de-firma-de-código-code-signing-policy)).

#### Si Windows no deja ejecutar `pqc-monitor.exe`

Primero verifica el `.zip` antes de extraerlo. `checksums.txt` contiene el hash de los paquetes de la release, no del `.exe`:

```powershell
$zip = "pqc-monitor_vX.Y.Z_windows_amd64.zip"
(Get-FileHash $zip -Algorithm SHA256).Hash.ToLower()
Select-String -Path checksums.txt -Pattern $zip
```

Los dos valores deben coincidir. Después, según el mensaje que veas:

| Mensaje | Causa | Qué hacer |
| :--- | :--- | :--- |
| «Windows protegió su PC» **con** el enlace «Más información» | SmartScreen: el archivo es nuevo y aún no tiene reputación. | Pulsa **Más información** y luego **Ejecutar de todas formas** (el botón no aparece hasta pulsar el enlace). También puedes quitar la marca de descarga con `Unblock-File .\pqc-monitor.exe` o en **Propiedades → Desbloquear**. |
| «Control inteligente de aplicaciones bloqueó…» (*Smart App Control*), solo con **Aceptar** | Smart App Control (Windows 11) bloquea todo ejecutable sin firma y **no admite excepciones por app**. No lo evitan `Unblock-File` ni compilar el binario tú mismo. | La única forma de ejecutarlo es desactivarlo en **Seguridad de Windows → Control de aplicaciones y navegador → Configuración de Control inteligente de aplicaciones → Desactivado**. En versiones antiguas de Windows 11 no se puede volver a activar sin restablecer el equipo. |
| «Windows protegió su PC» **sin** «Más información», o «bloqueada por el administrador» | Política de la organización (SmartScreen en modo «impedir omisión» o control de aplicaciones). | Solo el equipo de TI puede permitir la aplicación. |
| El `.exe` desaparece al descomprimir o Defender avisa de `Trojan:Win32/Wacatac` | Falso positivo del antivirus, frecuente en binarios Go sin firmar. | Si el hash coincide, restáuralo en **Seguridad de Windows → Historial de protección** y envíalo a Microsoft como falso positivo. |

Para saber si Smart App Control está activo (`On`), ejecuta en PowerShell `(Get-MpComputerStatus).SmartAppControlState` o `citool.exe -lp`.

## Uso y flags

### App de escritorio (modo por defecto)

Abre `pqc-monitor.app` (macOS), `pqc-monitor.exe` (Windows) o ejecuta el binario sin flags en Linux. Se abrirá directamente la ventana de la aplicación sin abrir ningún navegador ni escuchar en ningún puerto TCP.

### Modo CLI (`--version`, `--json`, `--cbom`, `--capture`, `--duration`, `--fail-on` y `probe`)

Desde terminal (con `pqc-monitor` en el `PATH`, `/Applications/pqc-monitor.app/Contents/MacOS/pqc-monitor` en macOS o `go run ./cmd/pqc-monitor`):

```bash
go run ./cmd/pqc-monitor --version
go run ./cmd/pqc-monitor --json --no-ssh --no-private
go run ./cmd/pqc-monitor --json --capture --duration 15s --no-private
go run ./cmd/pqc-monitor --cbom --no-ssh --no-private > inventario.cdx.json
go run ./cmd/pqc-monitor probe cloudflare.com
go run ./cmd/pqc-monitor probe --quic cloudflare.com
go run ./cmd/pqc-monitor probe --json --quic cloudflare.com
```

> **Cambio incompatible (JSON v0.2.0):** los snapshots `--json` y la exportación JSON añaden el veredicto `posible-downgrade` y los campos `transport`, `local_port`, `evidence`, `observation` y `capture`. El CSV añade las columnas `transporte` y `evidencia` al final.

> **Cambio incompatible (JSON v0.6.0):** en binarios Go, `client.version` y `client.min_version` dejan de contener la versión del compilador Go. La versión del runtime pasa a `client.runtime_version` y `client.runtime_min_version` (con `client.runtime: "Go"` o `"Electron"`), mientras que `client.version` y `client.min_version` son solo de la aplicación. El CBOM y las exportaciones leen la versión de la app, por lo que en apps Go sin versión de módulo el componente `application` ya no declara la versión de Go. Los scripts que leían `client.version` en apps Go deben usar los campos de runtime.

**Campos JSON nuevos y criterios actualizados:**

- `apps[].findings[]`: un hallazgo por cada veredicto distinto de `protegida`, en orden de severidad, con `verdict`, `count`, `destinations` (hasta tres destinos como `nombre:puerto` o `IP:puerto`, sin duplicados y ordenados), `more_destinations`, `action` y `owner` (`usuario`, `proveedor` o `verificar`).
- `apps[].action`: describe el peor veredicto con alcance (`N de M destinos (...): acción`); si hay un hallazgo `actualiza-app` oculto por un veredicto peor, añade `Además: ...`. Es el mismo texto que usan la GUI, Markdown y JSON.
- `summary.apps_to_update`: ahora cuenta **toda app con al menos un destino `actualiza-app`**, aunque su peor veredicto sea otro (por ejemplo, `sin-cifrar`). Puede ser mayor que antes con los mismos datos.
- `connections[].indeterminate_cause`: causa única de una conexión `indeterminado`: `pendiente`, `excluido`, `no-auditado`, `falta-nombre` (rechazo sin SNI) o `error`. Las conexiones determinadas no llevan causa. La acción incluye el siguiente paso correspondiente.
- `summary.indeterminate_by_cause`: recuento de conexiones indeterminadas por causa; la suma es igual a `summary.indeterminate_connections`.
- `apps[].client.runtime`, `runtime_version` y `runtime_min_version`: runtime que sirvió para estimar la capacidad (`Go` o `Electron`) y su versión/mínimo. Los consejos de `actualiza-app` piden, según el caso, una versión compilada con Go 1.24 o superior o basada en Electron 34 o superior, sin presentar la versión del runtime como versión de la app.
- `connections[].name_source: "usuario"`: nombre aplicado desde una prueba manual a un destino de la sesión. Tiene prioridad entre `dns-observado` y `dns-cache`; su confianza es `alta` si el certificado es válido para ese nombre y `aproximada` si no (SSH, QUIC o certificado no verificado). `POST /api/probe` acepta `apply_to: {"ip", "port", "transport"}` y añade `applied` y `apply_reason` a la respuesta; sin `apply_to` la respuesta no cambia.

### Modo servidor web local opcional (`--web`)

Si quieres usar la interfaz desde el navegador o en un entorno sin entorno gráfico:

```bash
go run ./cmd/pqc-monitor --web --no-browser --port 8080
```

En modo `--web` el servidor escucha exclusivamente en `127.0.0.1` y protege toda la API (`/api/snapshot`, `/api/events`, `/api/probe`, `/api/capture`, `/api/export`) con token aleatorio de 128 bits (`HttpOnly`/`SameSite=Strict`), validación de `Host`, `Origin`, `Cache-Control: no-store` en `/api/*` y CSP restrictiva (`default-src 'self'`, `base-uri 'none'`, `form-action 'self'`, `frame-ancestors 'none'`, `object-src 'none'`).

Cuando `--web` abre el navegador automáticamente, el token no se imprime en `stdout`; se entrega solo en la URL de arranque que recibe el navegador. Con `--no-browser` se imprime la URL con token para que puedas abrir la interfaz manualmente; trátala como un secreto de la sesión.

### Referencia de flags

| Flag | Por defecto | Descripción |
| :--- | :--- | :--- |
| `--web` | `false` | Levanta el servidor HTTP local en `127.0.0.1` en lugar de abrir la ventana de escritorio. |
| `--port <N>` | `0` (aleatorio) | Puerto TCP local en `127.0.0.1` para modo `--web` (`0` elige un puerto libre). |
| `--no-browser` | `false` | No abre automáticamente el navegador en modo `--web`. |
| `--interval <duración>` | `2s` | Intervalo de lectura de conexiones TCP y QUIC (p. ej. `5s`). |
| `--no-private` | `false` | Excluye del sondeo redes privadas (RFC 1918 y ULA IPv6). |
| `--no-ssh` | `false` | Desactiva el sondeo de destinos SSH (quedan como `excluido`). |
| `--exclude <lista>` | `""` | Hosts, IPs o rangos CIDR separados por comas a excluir del sondeo (p. ej. `10.0.0.0/8,corp.internal`). |
| `--apps-db <ruta>` | `""` | Archivo `apps.json` adicional cuyas entradas tienen prioridad sobre las embebidas. |
| `--capture` | `false` | Activa la captura pasiva opcional de metadatos de handshake y DNS (solo en memoria, sin elevación). |
| `--quic-ports <lista>` | `443` | Puertos UDP separados por comas a descubrir y sondear como QUIC (p. ej. `443,8443`). |
| `--json` | `false` | Emite un snapshot completo en JSON por `stdout` y termina sin abrir ventana. Excluyente con `--cbom`. |
| `--cbom` | `false` | Emite un inventario criptográfico **CycloneDX 1.6 CBOM** por `stdout` y termina sin abrir ventana. Excluyente con `--json`. |
| `--anonymize` | `false` | Solo con `--cbom`: sustituye el nombre del equipo por `equipo-anonimo` y el directorio personal de las rutas por `~` para compartir el CBOM fuera de la organización. Sin `--cbom` es un error. |
| `--duration <duración>` | `0s` | Periodo de observación antes de emitir `--json` o `--cbom` (p. ej. `60s`), manteniendo `--capture` activa. |
| `--fail-on <veredictos>` | `""` | Lista de veredictos separados por comas que hacen terminar el proceso con código **3** tras emitir la salida completa. |
| `--version` | `false` | Imprime versión, commit y versión de Go y termina. |

**Subcomando `probe`:**

```bash
pqc-monitor probe [--quic] [--json] [--fail-on VEREDICTOS] HOST[:PORT] [HOST[:PORT]...]
```

Sondea uno o varios hosts en paralelo (por TLS/SSH o por QUIC v1 si se indica `--quic`). Calcula el veredicto con cliente `desconocido` y termina con código **3** si alguno coincide con `--fail-on`.

## Exportación CBOM CycloneDX 1.6

`pqc-monitor` genera un **Cryptographic Bill of Materials (CBOM)** conforme a **CycloneDX 1.6** (`.cdx.json`) con:

- `metadata` (herramienta, versión, marca de tiempo, equipo local y procedencia de la sesión en `properties`: `pqc-monitor:capture-ever-active`, `pqc-monitor:capture-active-seconds`, `pqc-monitor:connections-observed`/`-estimated` y `pqc-monitor:destinations-probed`/`-by-port`/`-not-audited`/`-error`/`-pending`);
- componentes `application` por cada app (sin PIDs);
- activos `cryptographic-asset` de tipo `algorithm` (primitiva `kem`/`key-agree`/`signature` y `nistQuantumSecurityLevel`: 0 clásico, 3 ML-KEM-768, 5 ML-KEM-1024; `sntrup761` omite el nivel y marca `pqc-monitor:pqc=true`), `protocol` (QUIC representado como `tls` 1.3 con `pqc-monitor:transport=quic`, veredicto y evidencia) y `certificate`;
- grafo `dependencies` determinista y sin `bom-ref` duplicados.

Disponible desde el menú **Exportar → CBOM** en la GUI, en `/api/export?format=cbom` en modo `--web`, y por `stdout` con `--cbom`.

**CBOM anónimo.** La opción **Exportar → CBOM anónimo**, `/api/export?format=cbom&anonymize=1` o `--cbom --anonymize` sustituyen el nombre del equipo por `equipo-anonimo` y el prefijo del directorio personal de las rutas (`/Users/<usuario>`, `/home/<usuario>`, `C:\Users\<usuario>`) por `~`, y añaden `pqc-monitor:anonymized=true` en `metadata`. El resto del inventario es idéntico: **no elimina** destinos, direcciones IP, nombres SNI/DNS, certificados, nombres de aplicaciones ni rutas fuera del directorio personal. Revísalo antes de compartirlo fuera de la organización.

## Procedencia y seguridad de las exportaciones

Todas las exportaciones declaran de dónde salen sus datos, independientemente del estado de la captura al exportar:

- **JSON** (`--json` y exportación): bloque `provenance` con los periodos en que la captura pasiva estuvo activa (inicio, fin e interfaces, hasta 50), el total de segundos de captura, las conexiones `observadas` frente a `estimadas` y los destinos por resultado de sondeo (sondeados, por puerto, no auditados, con error y pendientes) con la fecha del sondeo más antiguo. `capture` sigue siendo el estado en vivo.
- **Markdown**: línea destacada `> **Procedencia:** …` bajo la fecha de generación y una sección **Destinos** con aplicación, destino, transporte, protocolo, grupo o KEX, evidencia y veredicto.
- **CSV**: columnas `fuente_cliente`, `confianza_cliente`, `sondeado_en` y `observado_en` (RFC 3339 UTC) añadidas al final; las 11 primeras no cambian de nombre ni de posición.
- **CBOM**: propiedades de procedencia en `metadata` (ver arriba).

Los valores que llegan de la red o del sistema (nombres de host, banners, nombres de app) se tratan como no confiables: las celdas CSV que empiezan por `=`, `+`, `-`, `@`, tabulador o retorno de carro llevan un `'` delante para que las hojas de cálculo no las evalúen, el Markdown escapa la sintaxis de enlaces, imágenes, código y HTML, y los nombres SAN/CN de un certificado solo se usan como nombre de destino si son nombres DNS válidos.

## Uso en CI (`--fail-on`)

Ejemplo de workflow de GitHub Actions para auditar endpoints propios (TLS, QUIC y SSH) y fallar el *pipeline* (código de salida **3**) si alguno queda en `sin-pqc-proveedor`, `legacy` o `sin-cifrar`:

```yaml
name: PQC Endpoints Check
on:
  schedule:
    - cron: '0 6 * * 1'
  workflow_dispatch:

jobs:
  pqc-audit:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-go@v5
        with:
          go-version-file: go.mod
      - name: Auditar servidores TLS y SSH
        run: |
          go run ./cmd/pqc-monitor probe \
            --fail-on sin-pqc-proveedor,legacy,sin-cifrar \
            api.example.com git.example.com:22
      - name: Auditar endpoint QUIC/HTTP3
        run: |
          go run ./cmd/pqc-monitor probe --quic \
            --fail-on sin-pqc-proveedor,legacy \
            cloudflare.com
```

## Permisos de captura pasiva por sistema operativo

La captura pasiva está **desactivada por defecto** y `pqc-monitor` **nunca pide elevación de privilegios ni instala drivers**. Si el usuario ya tiene permiso de captura en el sistema operativo, puede activarla con `--capture` o desde el botón superior de la GUI (que solicita confirmación la primera vez en cada sesión):

- **macOS (`access_bpf`):** añade tu usuario al grupo dueño de `/dev/bpf*` (instalando *ChmodBPF* de Wireshark o ejecutando `sudo dseditgroup -o edit -a $USER -t user access_bpf`) y reinicia la sesión.
- **Linux (`cap_net_raw`):** concede la capacidad únicamente al binario con:
  ```bash
  sudo setcap cap_net_raw+ep $(which pqc-monitor)
  ```
- **Windows (Npcap):** instala [Npcap](https://npcap.com) dejando **desmarcada** la opción *"Restrict Npcap driver's access to Administrators only"*.

Si activas `--capture` sin estos permisos, la herramienta informa el motivo por `stderr` (o en la GUI con las instrucciones del SO), marca `capture.state = "no-disponible"` y continúa funcionando en modo estimado.

## Nota sobre sondeos SSH (`[preauth]`)

Cuando una aplicación mantiene una conexión SSH abierta hacia el puerto `22`, `pqc-monitor` abre una conexión TCP breve hacia ese destino, lee el banner y el paquete `KEXINIT` y cierra inmediatamente **sin autenticarse**. En servidores OpenSSH esto genera una entrada `[preauth]` en el log del servidor, lo que podría disparar reglas estrictas de `fail2ban` o alertas EDR.

- Los resultados se cachean 30 minutos (5 minutos en caso de error) para minimizar conexiones.
- Puedes desactivar por completo los sondeos SSH con `--no-ssh`, excluir redes internas con `--no-private` o excluir hosts/CIDR concretos con `--exclude`.

## Limitaciones

`pqc-monitor` prioriza ser transparente, sin elevación de privilegios y sin interceptar tráfico de aplicación:

- **Negociación observada solo con captura:** por defecto (sin `--capture`), todos los veredictos tienen evidencia `estimada` (el veredicto `protegida` es **probable**, no confirmado) y no se detectan *downgrades*. La negociación real (`observada` / **Protegida (confirmada)**) y el veredicto `posible-downgrade` requieren activar la captura pasiva opcional.
- **QUIC en Windows solo con captura:** en macOS y Linux los sockets UDP conectados hacia puertos QUIC se descubren sin captura. En Windows la tabla UDP del sistema operativo no expone la dirección remota, por lo que las conexiones QUIC solo aparecen cuando la captura pasiva está activa con Npcap.
- **Sin descifrado de datos de aplicación ni escritura en disco:** incluso con captura activa, solo se leen metadatos de handshake (`ClientHello`/`ServerHello`, `KEXINIT` y QUIC `Initial`) en búferes de memoria acotados (16 KiB por dirección, 10 s de expiración) y, del DNS sin cifrar (puerto 53), el nombre consultado y las direcciones A/AAAA de su cadena de respuesta.
- **Sin privilegios de administrador:** los procesos protegidos o pertenecientes a otros usuarios del sistema no siempre exponen su nombre o ruta de ejecutable; sus conexiones se conservan en el inventario etiquetadas como `"sin acceso"`.
- **Nombres de host aproximados:** sin captura pasiva (en macOS y Linux), los nombres se resuelven mediante PTR validado o certificado (confianza aproximada, marcados con `≈`). Los nombres de dominios reservados que nunca resuelven en Internet (`.invalid`, `.test`, `.example`, `.localhost`, `.local`) se descartan: por ejemplo, los frontales de Google responden a un sondeo sin SNI con un certificado `invalid2.invalid`, y esos destinos se muestran solo con su IP. Con captura activa, el SNI observado tiene confianza `alta` (si el cliente usa ECH, el SNI externo se marca como frontal ECH).
- **Nombres por DNS observado:** con captura activa, una respuesta DNS sin cifrar a una consulta del propio equipo nombra con confianza `alta` (`dns-observado`) las conexiones hacia sus direcciones. Solo se acepta si corresponde a una consulta observada (mismo identificador, servidor, puertos y nombre, en menos de 5 s). Los nombres se guardan solo en memoria (máx. 30 min y 4096 IPs), se borran al detener la captura y nunca se exportan si no corresponden a una conexión. No funciona con DNS cifrado (DoH en el navegador, DoT, iCloud Private Relay, DNS de una VPN) ni con resoluciones hechas antes de activar la captura o servidas desde la caché del sistema. Si varias webs comparten una IP, el nombre es el de la resolución más reciente cuando se vio la conexión, no necesariamente el de esa conexión; solo el SNI identifica la conexión concreta.
- **Bibliotecas TLS enlazadas dinámicamente:** sin captura activa, la capacidad de clientes que dependen de OpenSSL, Schannel o SecureTransport sin entrada en la base de conocimiento aparece como `desconocido`. Con captura activa, la capacidad real se observa directamente en sus handshakes.
- **Estimación de apps Electron:** sin entrada en la base de conocimiento ni captura, se estima leyendo la versión de Electron que distribuye la app (umbral 34: Electron 34 usa Chromium 132 y activa X25519MLKEM768 por defecto). Se asigna confianza `media` (marcada con `≈`), porque el código Node del proceso principal puede usar una pila TLS distinta de la de Chromium o la app puede desactivar el grupo; si la captura observa lo contrario, prevalece lo observado. En **macOS** se lee `CFBundleVersion` de `Contents/Frameworks/Electron Framework.framework/Versions/A/Resources/Info.plist` en el bundle `.app` más externo (también para procesos auxiliares dentro del bundle). En **Windows y Linux** se lee el archivo `version` junto al ejecutable solo si también existe `resources/app.asar` o `resources/app`; en la práctica funciona cuando el empaquetador incluye esos archivos, y si falta `version` la capacidad queda en `desconocido`. Una entrada aplicable de `data/apps.json` con versión legible prevalece sobre la estimación de Electron.
- **Versión de apps Go:** se separa la versión de la app (metadato del SO o versión publicada del módulo principal, descartando `(devel)` y pseudoversiones) de la versión del compilador, que se guarda en `client.runtime_version`. Los consejos de actualización para binarios Go piden una versión compilada con Go 1.24 o superior, no «la versión 1.24» de la app. Si la app Go no declara versión de módulo, `client.version` queda vacía y el CBOM no declara la versión de Go como versión de la aplicación.
- **Prueba manual aplicada:** una prueba asociada a un destino de la sesión contacta únicamente la IP y el puerto de esa conexión, ignora la caché, respeta las exclusiones y valida que el nombre sea un DNS válido (se rechaza una IP como nombre y un destino ajeno a la sesión sin abrir conexiones). El nombre del usuario queda en memoria durante la sesión y se usa en sondeos posteriores y en conexiones nuevas al mismo destino, salvo que un SNI o DNS observado tenga mayor prioridad.

## Contribuir a la base de conocimiento (`data/apps.json`)

La detección de aplicaciones conocidas se apoya en [`data/apps.json`](data/apps.json), que se embebe en el binario y se puede extender o sobrescribir localmente con `--apps-db <ruta>`. Incluye Chrome, Edge, Firefox, Safari, Brave (1.73.86+, Chromium 131) y Opera (116+, Chromium 131) además de OpenSSH; solo se añaden entradas cuya versión mínima esté respaldada por una fuente verificable (una entrada dudosa es peor que un `desconocido`).

Para añadir o actualizar una entrada mediante Pull Request:

1. Incluye todos los campos obligatorios:
   - `id`: identificador único en minúsculas con guiones.
   - `name`: nombre visible de la aplicación.
   - `protocol`: `"tls"` o `"ssh"`.
   - `executables`: mapa por sistema operativo (`"windows"`, `"darwin"`, `"linux"`) con los nombres de ejecutable observados.
   - `min_version`: versión mínima que habilita PQC por defecto (se compara por segmentos numéricos e ignora sufijos).
   - `algorithm`: algoritmo PQC principal soportado (p. ej. `X25519MLKEM768` o `mlkem768x25519-sha256`).
   - `source`: **obligatorio**, URL `https://` a documentación oficial o notas de versión que respalden la versión mínima.
   - `verified`: fecha de verificación en formato `YYYY-MM-DD`.
   - `notes` *(opcional)*: aclaraciones breves.
2. Verifica el esquema ejecutando `go test ./internal/clientcap/...` antes de abrir el PR.

Ejemplo de entrada válida:

```json
{
  "apps": [
    {
      "id": "mozilla-firefox",
      "name": "Mozilla Firefox",
      "protocol": "tls",
      "executables": {
        "windows": ["firefox.exe"],
        "darwin": ["firefox", "Firefox"],
        "linux": ["firefox", "firefox-bin", "firefox-esr"]
      },
      "min_version": "132",
      "algorithm": "X25519MLKEM768",
      "source": "https://www.firefox.com/en-US/firefox/132.0/releasenotes/",
      "verified": "2026-12-12"
    }
  ]
}
```

## Desarrollo y pruebas

```bash
go vet ./...
go test ./...
```

## Política de firma de código (Code signing policy)

Los binarios de Windows se firmarán con firma de código gratuita de [SignPath.io](https://about.signpath.io) y certificado de [SignPath Foundation](https://signpath.org) (*Free code signing provided by [SignPath.io](https://about.signpath.io), certificate by [SignPath Foundation](https://signpath.org)*).

- **Estado:** solicitud al programa de SignPath Foundation pendiente. Hasta su aprobación, el `.exe` se publica sin firmar; el procedimiento y la configuración están en [docs/code-signing.md](docs/code-signing.md).
- **Qué se firma:** solo `pqc-monitor.exe`, compilado por el workflow de GitHub Actions a partir de este repositorio, en runners alojados por GitHub. No se firman binarios de terceros.
- **Roles:** autores (*committers*), revisores y aprobadores de cada petición de firma: el [propietario del repositorio](https://github.com/franciscohoracio). Todos los miembros usan autenticación multifactor en GitHub y en SignPath. Cada release necesita aprobación manual.
- **Privacidad:** pqc-monitor no tiene telemetría y no transfiere información a otros sistemas en red, salvo cuando el usuario o quien lo opera lo solicita. La única actividad de red propia son los sondeos de handshake TLS, SSH y QUIC hacia los destinos con los que ya se comunican tus aplicaciones (desactivables con `--no-ssh`, `--no-private` y `--exclude`) y los que pides en «Probar host» o con `pqc-monitor probe`. *This program will not transfer any information to other networked systems unless specifically requested by the user or the person installing or operating it.*

## Licencia

Distribuido bajo licencia [Apache-2.0](LICENSE).
