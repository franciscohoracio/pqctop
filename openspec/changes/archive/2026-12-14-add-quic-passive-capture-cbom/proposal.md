# Proposal

## Why

El MVP1 tiene dos puntos ciegos que limitan su utilidad. En un snapshot real en macOS, solo 2 de 34 conexiones salieron `protegida`, el 68 % de los clientes quedó `desconocido` y 8 destinos quedaron `indeterminado` porque el servidor rechazó el sondeo sin SNI.

1. **Mide capacidades, no negociaciones.** La herramienta infiere el veredicto sondeando el servidor y estimando el cliente. No puede confirmar que una conexión usó PQC ni detectar un *downgrade*.
2. **No ve QUIC.** Chrome y las apps Electron envían buena parte de su tráfico por HTTP/3. En el mismo equipo había 12 sockets UDP conectados a `:443` (Chrome y Claude) que no aparecían en el inventario.

Además, el resultado no puede usarse en procesos de cumplimiento ni en CI. No hay un inventario criptográfico en un formato estándar (CBOM) ni un código de salida que haga fallar un *pipeline*.

Hay tres hechos que hacen viable abordarlo ahora:

- En TLS 1.3, el grupo elegido viaja en claro en el `key_share` del ServerHello.
- En SSH, los `KEXINIT` de ambos lados también viajan en claro.
- Los paquetes Initial de QUIC se pueden descifrar por diseño (RFC 9001).

Por eso, observar la negociación real solo requiere leer metadatos de handshake. No hace falta MITM ni descifrar tráfico de aplicación.

## What Changes

- **Descubrimiento de QUIC sin privilegios.** El sistema enumera los sockets UDP conectados hacia los puertos QUIC (por defecto el 443). Los atribuye a su proceso igual que las conexiones TCP y los incluye en el inventario con protocolo `quic`. Esto funciona en macOS y Linux. En Windows la tabla UDP no expone la dirección remota, así que allí QUIC solo se descubre con la captura pasiva.
- **Sondeo QUIC activo.** El sistema envía a cada destino QUIC un paquete Initial con un ClientHello que pone primero los grupos híbridos post-cuánticos. Descifra el Initial de respuesta y clasifica el servidor según el grupo elegido en el ServerHello, sin completar el handshake.
- **Modo de observación pasiva opcional (`--capture` y un ajuste en la GUI), desactivado por defecto.** Si el sistema operativo ya concede permiso de captura al usuario, el sistema lee solo metadatos de handshake (ClientHello y ServerHello de TLS, `KEXINIT` de SSH y paquetes Initial de QUIC) y obtiene:
  - el grupo o KEX realmente negociado por conexión;
  - si el cliente ofreció PQC;
  - el SNI real, que pasa a ser una fuente de nombre de confianza alta;
  - señales de posible *downgrade*.

  Los permisos válidos son el grupo `access_bpf` en macOS, `cap_net_raw` en Linux y Npcap sin restricción de administrador en Windows. La herramienta MUST NOT pedir elevación de privilegios ni escribir paquetes en disco.
- **Veredicto con evidencia.** Cada veredicto indica si se basa en una negociación **observada** o en una **estimación**. Hay cambios en los veredictos:
  - `protegida` solo se presenta como confirmada cuando se observó un grupo PQC.
  - Se añade el veredicto **`posible-downgrade`**: el cliente ofreció PQC, el sondeo confirma que el servidor lo soporta y aun así se negoció un grupo clásico.
  - **BREAKING (JSON):** nuevo valor de `verdict` y nuevos campos `evidence` y `observation` en cada conexión. Los consumidores que validen enumeraciones cerradas deben actualizarse.
- **Exportación CBOM CycloneDX 1.6.** El inventario se exporta como `*.cdx.json`. Incluye componentes de aplicación y activos criptográficos (protocolos, algoritmos de intercambio de claves y certificados), marcados como post-cuánticos o no. Está disponible desde la GUI (diálogo nativo), en modo `--web` y con `--cbom` en el CLI.
- **Código de salida para CI.** El flag `--fail-on <veredictos>` en `--json`, `--cbom` y `probe` termina con código **3** si alguna conexión o sondeo tiene uno de los veredictos indicados. El nuevo flag `--duration` permite observar durante un periodo antes de emitir el resultado.

**Fuera de alcance:**

- Modo flota, agente o colector central.
- Observación pasiva de DNS.
- Descifrado de cualquier dato que no sea el handshake.
- Persistencia entre sesiones.
- Las mejoras de detección de cliente (Electron, bibliotecas TLS embebidas) y de STARTTLS, que irán en cambios propios.

## Capabilities

### New Capabilities
- `passive-capture`: observación opcional y sin elevación de metadatos de handshake TLS, SSH y QUIC. Cubre la disponibilidad y los permisos por sistema operativo, el reensamblado acotado, la correlación con conexiones y procesos, la privacidad de los datos capturados y las señales de *downgrade*.
- `cbom-export`: generación de un inventario criptográfico CycloneDX 1.6 (CBOM) a partir del snapshot de la sesión.

### Modified Capabilities
- `connection-discovery`: se enumeran los sockets UDP conectados a puertos QUIC y se registra el puerto local de cada conexión para correlacionarla con la captura. Se añade la fuente de nombre `sni-observado`, de confianza alta.
- `server-probing`: se añade el sondeo QUIC de los destinos UDP y la prueba manual de QUIC.
- `client-capability`: una capacidad observada en el ClientHello o el `KEXINIT` del cliente tiene prioridad sobre la estimación.
- `pqc-verdict`: se añaden la evidencia (`observada` o `estimada`), el veredicto `posible-downgrade` con su lugar en el orden de severidad y el lenguaje honesto diferenciado entre `protegida` confirmada y probable.
- `monitor-ui`: indicador y ajuste de captura, columna de protocolo con QUIC, marca de evidencia, filtro de `posible-downgrade`, exportación CBOM y ayuda actualizada.
- `cli`: nuevos flags `--capture`, `--cbom`, `--fail-on` y `--duration`, `probe --quic` y el código de salida 3.

## Impact

- **Código:**
  - `internal/sockets`: UDP y puerto local.
  - `internal/probe`: nuevo `quic.go`.
  - Paquete nuevo `internal/handshake`: parsers puros de ClientHello y ServerHello, `KEXINIT` y QUIC Initial, compartidos por el sondeo y la captura.
  - Paquete nuevo `internal/capture`: backends BPF en macOS, `AF_PACKET` en Linux y Npcap en Windows.
  - `internal/model`: evidencia, observación y nuevo veredicto.
  - `internal/store` y `internal/server/export.go`: CycloneDX.
  - `cmd/pqc-monitor`: flags y coordinador.
  - `web/static`.
- **Dependencias:** ninguna nueva. QUIC Initial usa `crypto/hkdf`, `crypto/aes` y `crypto/cipher` de la stdlib, y el ClientHello se genera con `crypto/tls.QUICClient`. La captura usa `golang.org/x/sys`, y en Windows carga `wpcap.dll` de forma dinámica, sin cgo.
- **Restricciones del proyecto:** hay que actualizar `openspec/config.yaml`. "Sin captura de paquetes" pasa a "sin captura de paquetes por defecto; captura pasiva opt-in limitada a metadatos de handshake, en memoria y sin elevación".
- **Red:** el sondeo QUIC añade un datagrama UDP de unos 1200 bytes (más sus reintentos) por destino QUIC, con la misma caché y los mismos límites que TLS. La captura no genera tráfico.
- **Compatibilidad:** el JSON gana los campos `evidence`, `observation`, `local_port` y `transport`, y el valor de veredicto `posible-downgrade`. Los CSV y Markdown añaden las columnas de protocolo y evidencia. Las golden de exportación se actualizan.
- **Documentación:** en el README y la ayuda cambian las limitaciones de "no observa la negociación" y "sin QUIC". Se añade una guía de permisos de captura por sistema operativo.
