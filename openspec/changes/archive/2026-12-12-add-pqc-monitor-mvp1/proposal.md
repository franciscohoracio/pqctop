# Proposal

## Why

La migración a criptografía post-cuántica (PQC) ya está en marcha: navegadores, OpenSSH, Go y los grandes CDN negocian intercambios híbridos como `X25519MLKEM768`. Aun así, una persona o un equipo de seguridad no tiene forma sencilla de responder **qué aplicaciones de su equipo siguen expuestas a ataques *harvest now, decrypt later* y qué hacer con cada una**. Herramientas como `testssl.sh` o `sslyze` auditan servidores uno a uno. No relacionan esos servidores con las aplicaciones locales ni dicen si la versión de la app aprovecha la PQC del servidor.

## What Changes

Esta propuesta crea desde cero el MVP1 de `pqc-monitor`: una aplicación de escritorio open source, multiplataforma (Windows, macOS y Linux) y sin permisos de administrador.

- Descubre las conexiones TCP activas y las atribuye a su aplicación y PID. Las conserva en un historial de sesión.
- Resuelve el hostname de cada destino cuando es posible, indicando con qué grado de confianza se obtuvo.
- Sondea activamente el servidor de cada destino:
  - TLS: grupo de intercambio de claves negociado y certificado.
  - SSH: algoritmos KEX anunciados en `KEXINIT`.
  - Los puertos de protocolos en texto claro se marcan por número de puerto.
- Estima si la aplicación local ofrece PQC:
  - Binarios Go, por la versión del compilador.
  - Apps conocidas, comparando su versión con una base de conocimiento en `apps.json`.
- Combina el estado del servidor y el del cliente en un veredicto que indica la acción a tomar: protegida, actualiza la app, depende del proveedor, legacy o sin cifrar.
- Abre una **ventana de aplicación de escritorio nativa** con Wails v2 (`.app` en macOS, `.exe` sin consola en Windows y binario nativo en Linux), embebiendo la interfaz HTML/CSS/JS sin abrir el navegador del sistema ni exponer un puerto TCP local, con estas partes:
  - Vista por aplicación ordenada por riesgo.
  - Tabla de conexiones en vivo.
  - Prueba manual de cualquier host.
  - Ayuda sobre lo que se mide y qué no.
  - Exportación a JSON, CSV y Markdown mediante diálogo nativo de guardado.
- Mantiene un modo servidor web local opcional (`--web`) protegido con token de sesión y validación del header `Host`, además de modos CLI sin interfaz (`--json` y `probe`).

**Fuera de alcance** (quedan para el roadmap):

- Captura de paquetes y detección de downgrade real.
- QUIC/HTTP3.
- VPN/WireGuard.
- CBOM CycloneDX y modo flota.
- Icono en la bandeja del sistema (*system tray*).

## Capabilities

### New Capabilities
- `connection-discovery`: enumerar conexiones TCP activas, atribuirlas a un proceso, filtrar destinos irrelevantes, mantener el historial de sesión y resolver nombres de host con su nivel de confianza.
- `server-probing`: sondear activamente los destinos TLS y SSH, detectar texto claro por puerto, cachear resultados y ejecutar pruebas manuales.
- `client-capability`: estimar si una aplicación local ofrece PQC a partir de la versión de Go del binario, de la versión de la app y de la base de conocimiento `apps.json`.
- `pqc-verdict`: clasificar el estado del servidor y combinarlo con la capacidad del cliente en un veredicto con una acción recomendada.
- `monitor-ui`: aplicación de escritorio nativa (Wails v2) con resumen, vistas por app y por conexión, prueba manual, ayuda, actualización en vivo y exportación, más modo servidor web local opcional (`--web`).
- `local-access-security`: restringir el acceso a la UI y a la API locales al usuario del equipo (loopback, token de sesión, validación de `Host`, CSP).
- `cli`: flags de configuración y modos sin interfaz para obtener un snapshot o probar un host.

### Modified Capabilities
_Ninguna: es un proyecto nuevo y no existen specs previas._

## Impact

- **Código:** proyecto Go nuevo con `cmd/pqc-monitor`, `internal/{sockets,names,probe,clientcap,model,store,server}`, `web/static`, `data/apps.json` y `wails.json`.
- **Dependencias:** Go ≥ 1.26, `github.com/wailsapp/wails/v2`, `github.com/shirou/gopsutil/v4`, `golang.org/x/sys` y `howett.net/plist`.
- **Red:** la herramienta abre conexiones salientes de sondeo solo hacia destinos que las apps ya contactaron. En SSH quedan registros `[preauth]` en el servidor; se puede desactivar con `--no-ssh` o `--exclude`.
- **Distribución:** matriz nativa en GitHub Actions (`macos`, `windows`, `ubuntu`) generando `pqc-monitor.app`, `pqc-monitor.exe` y binario Linux con `checksums.txt`, sin firma en el MVP1.
- **Documentación:** README con la sección de limitaciones.
