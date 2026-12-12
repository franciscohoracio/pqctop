# pqc-monitor

Aplicación de escritorio open source (Apache-2.0) multiplataforma (**macOS, Windows y Linux**), sin permisos de administrador, que muestra en su propia ventana nativa qué aplicaciones de tu equipo están protegidas con **criptografía post-cuántica (PQC)** frente a ataques *harvest now, decrypt later* (HNDL) y qué acción tomar con cada una.

![Vista de aplicaciones de pqc-monitor](docs/screenshots/gui-apps.png)

## Qué hace

- Se abre como **aplicación de escritorio nativa** (Wails v2 sobre el webview del sistema operativo: `WKWebView`, `WebView2`, `WebKitGTK`), sin abrir tu navegador ni exponer puertos TCP locales.
- Descubre las conexiones TCP salientes activas y las atribuye a su aplicación y PID, conservando un historial durante la sesión.
- Sondea activamente los servidores TLS y SSH de esos destinos para detectar soporte de intercambio de claves híbrido post-cuántico (como `X25519MLKEM768` o `mlkem768x25519-sha256`), y marca por puerto los protocolos en texto claro.
- Estima la capacidad PQC de las aplicaciones locales (binarios Go vía `debug/buildinfo`, cliente OpenSSH vía `-V` y base de conocimiento embebida `data/apps.json`).
- Combina ambos lados en un veredicto accionable (`protegida`, `actualiza-app`, `servidor-listo`, `sin-pqc-proveedor`, `legacy`, `sin-cifrar` o `indeterminado`), con exportación nativa a JSON, CSV y Markdown, modo servidor web opcional (`--web`) y CLI (`--json`, `probe`).
- Funciona completamente en local: sin telemetría, sin drivers y sin interceptar tráfico.

## Instalación

### Desde Releases (paquetes precompilados)

Descarga el paquete de tu sistema desde GitHub Releases (`pqc-monitor.app` para macOS, `pqc-monitor.exe` para Windows o `pqc-monitor` para Linux) junto con `checksums.txt`, y verifica el hash antes de abrirlo:

```bash
# macOS / Linux (con checksums.txt descargado junto al paquete)
shasum -a 256 -c checksums.txt --ignore-missing
```

**macOS — instalación sin cuenta de Apple Developer (coste 0):** el proyecto no paga firma ni notarización. El bundle se firma en modo *ad-hoc* y se instala sin cuarentena con:

```bash
# Descarga la última release con curl (no aplica cuarentena), verifica SHA-256,
# firma ad-hoc e instala en /Applications
./scripts/install-macos.sh
# versión concreta u otra carpeta destino:
VERSION=v0.1.0 DEST=~/Applications ./scripts/install-macos.sh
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

### Avisos de Gatekeeper (macOS) y SmartScreen (Windows)

En el MVP1 los binarios de release no están notarizados (eso requiere cuenta de pago), pero el bundle de macOS sí se firma en modo **ad-hoc** —gratis— al compilarlo o instalarlo, así que macOS no lo marca como “dañado”. En Windows no hay firma Authenticode (con checksums SHA-256):

- **macOS (Gatekeeper):** lo más simple es instalar con `scripts/install-macos.sh`, que descarga sin cuarentena, verifica el SHA-256 y firma el bundle. Si abres el `.app` descargado por el navegador sin ese paso, macOS pedirá confirmación: **Ajustes del Sistema → Privacidad y seguridad → “Abrir de todos modos”** (una sola vez). Como alternativa manual:
  ```bash
  xattr -dr com.apple.quarantine pqc-monitor.app
  codesign --force --deep --sign - pqc-monitor.app
  ```
- **Windows (SmartScreen):** tras verificar el hash (`Get-FileHash .\pqc-monitor.exe -Algorithm SHA256`), selecciona **Más información → Ejecutar de todas formas**.

## Uso y flags

### App de escritorio (modo por defecto)

Abre `pqc-monitor.app` (macOS), `pqc-monitor.exe` (Windows) o ejecuta el binario sin flags en Linux. Se abrirá directamente la ventana de la aplicación sin abrir ningún navegador ni escuchar en ningún puerto TCP.

### Modo CLI (`--version`, `--json` y `probe`)

Desde terminal (en macOS usando `./dist/pqc-monitor.app/Contents/MacOS/pqc-monitor`):

```bash
./dist/pqc-monitor.app/Contents/MacOS/pqc-monitor --version
./dist/pqc-monitor.app/Contents/MacOS/pqc-monitor --json --no-ssh --no-private
./dist/pqc-monitor.app/Contents/MacOS/pqc-monitor probe cloudflare.com
./dist/pqc-monitor.app/Contents/MacOS/pqc-monitor probe --json cloudflare.com
```

### Modo servidor web local opcional (`--web`)

Si quieres usar la interfaz desde el navegador o en un entorno sin entorno gráfico:

```bash
./dist/pqc-monitor.app/Contents/MacOS/pqc-monitor --web --no-browser --port 8080
```

En modo `--web` el servidor escucha exclusivamente en `127.0.0.1` y protege toda la API con token aleatorio de 128 bits (`HttpOnly`/`SameSite=Strict`), validación de `Host`, `Origin` y `Content-Security-Policy: default-src 'self'`.

### Referencia de flags

| Flag | Por defecto | Descripción |
| :--- | :--- | :--- |
| `--web` | `false` | Levanta el servidor HTTP local en `127.0.0.1` en lugar de abrir la ventana de escritorio. |
| `--port <N>` | `0` (aleatorio) | Puerto TCP local en `127.0.0.1` para modo `--web` (`0` elige un puerto libre). |
| `--no-browser` | `false` | No abre automáticamente el navegador en modo `--web`. |
| `--interval <duración>` | `2s` | Intervalo de lectura de conexiones TCP (p. ej. `5s`). |
| `--no-private` | `false` | Excluye del sondeo redes privadas (RFC 1918 y ULA IPv6). |
| `--no-ssh` | `false` | Desactiva el sondeo de destinos SSH (quedan como `excluido`). |
| `--exclude <lista>` | `""` | Hosts, IPs o rangos CIDR separados por comas a excluir del sondeo (p. ej. `10.0.0.0/8,corp.internal`). |
| `--apps-db <ruta>` | `""` | Archivo `apps.json` adicional cuyas entradas tienen prioridad sobre las embebidas. |
| `--json` | `false` | Emite un snapshot completo en JSON por `stdout` y termina sin abrir ventana. |
| `--version` | `false` | Imprime versión, commit y versión de Go y termina. |

## Nota sobre sondeos SSH (`[preauth]`)

Cuando una aplicación mantiene una conexión SSH abierta hacia el puerto `22`, `pqc-monitor` abre una conexión TCP breve hacia ese destino, lee el banner y el paquete `KEXINIT` y cierra inmediatamente **sin autenticarse**. En servidores OpenSSH esto genera una entrada `[preauth]` en el log del servidor, lo que podría disparar reglas estrictas de `fail2ban` o alertas EDR.

- Los resultados se cachean 30 minutos (5 minutos en caso de error) para minimizar conexiones.
- Puedes desactivar por completo los sondeos SSH con `--no-ssh`, excluir redes internas con `--no-private` o excluir hosts/CIDR concretos con `--exclude`.

## Limitaciones

`pqc-monitor` prioriza ser transparente, sin privilegios y sin interceptar tráfico:

- **Capacidad medida vs. negociación observada:** la herramienta **no captura paquetes ni observa la negociación real** de las aplicaciones. Mide la capacidad del servidor mediante un sondeo independiente y estima la capacidad del cliente. Por ello, el veredicto `protegida` representa siempre **protección probable**, no confirmada, y no detecta ataques de *downgrade* en curso.
- **Sin soporte de QUIC / HTTP/3 (UDP):** solo se enumeran conexiones TCP. El tráfico de navegadores que negocian HTTP/3 sobre QUIC hacia servicios como Google o Cloudflare no aparece en el inventario.
- **Sin privilegios de administrador:** los procesos protegidos o pertenecientes a otros usuarios del sistema no siempre exponen su nombre o ruta de ejecutable; sus conexiones se conservan en el inventario etiquetadas como `"sin acceso"`.
- **Nombres de host aproximados en macOS y Linux:** sin caché DNS accesible sin privilegios, los nombres se resuelven mediante PTR validado o certificado (confianza aproximada, marcados con `≈`). Destinos detrás de CDN que rechazan sondeos sin SNI pueden quedar como `desconocido` y se pueden comprobar manualmente indicando el hostname.
- **Conexiones muy breves:** al basarse en lectura periódica (*polling*), las conexiones que abren y cierran entre dos lecturas pueden no observarse.
- **Bibliotecas TLS enlazadas dinámicamente:** la capacidad de clientes que dependen de OpenSSL, Schannel o SecureTransport sin entrada en la base de conocimiento aparece como `desconocido`.

## Contribuir a la base de conocimiento (`data/apps.json`)

La detección de aplicaciones conocidas se apoya en [`data/apps.json`](data/apps.json), que se embebe en el binario y se puede extender o sobrescribir localmente con `--apps-db <ruta>`.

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

## Licencia

Distribuido bajo licencia [Apache-2.0](LICENSE).
