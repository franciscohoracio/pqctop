# Design

## Context

La motivación está en `proposal.md` (sección Why) y los requisitos en `specs/`. Estado actual relevante:

- `internal/sockets` enumera solo TCP con gopsutil v4. Guarda el historial por `(app, IP remota, puerto remoto)` y no conserva el puerto local, que es imprescindible para correlacionar flujos capturados.
- En macOS y Linux gopsutil ya devuelve los sockets UDP conectados con dirección remota. En este equipo aparecieron 12 hacia `:443` (Chrome y Claude). En Windows, `GetExtendedUdpTable` solo expone la dirección local y el PID.
- `internal/probe` sondea TLS con `crypto/tls` y SSH con un parser propio de `KEXINIT`. El cliente de sondeo es Go 1.27, y `crypto/tls` ofrece `QUICClient`, `crypto/hkdf`, `X25519MLKEM768`, `SecP256r1MLKEM768` y `SecP384r1MLKEM1024`.
- `model.Combine` calcula el veredicto a partir de `ServerState` y `ClientSupport`. No hay noción de evidencia.
- Restricciones del proyecto: núcleo `internal/*` sin cgo, dependencias mínimas y nada escrito en disco salvo exportaciones. Hasta este cambio regía también "sin captura de paquetes", que este cambio relaja de forma opt-in (ver D9).

## Goals / Non-Goals

**Goals:**
- Un único parser puro de handshakes (TLS, SSH y QUIC Initial) compartido por el sondeo activo y la captura, probado con tablas y *fuzzing*.
- Captura en los tres sistemas operativos sin cgo y sin dependencias nuevas.
- Coste de CPU acotado y observable cuando la captura está activa.
- Reglas de veredicto deterministas en funciones puras de `internal/model`.

**Non-Goals:**
- Completar handshakes QUIC u obtener el certificado por QUIC. El certificado sigue saliendo del sondeo TLS sobre TCP, si existe.
- Elegir interfaces de captura desde la GUI. Se capturan todas las elegibles (ver D4).
- Persistir el ajuste de captura entre sesiones. El estado vale solo para la sesión y `--capture` lo fija al arrancar.
- Analizar DTLS, WireGuard o IPsec.

## Decisions

### D1. Paquete puro `internal/handshake`
Contiene funciones sin E/S:
- `ParseClientHello` y `ParseServerHello`: versión, grupos ofrecidos, `key_share`, grupo elegido, SNI y ECH. Detectan HelloRetryRequest por el `random` mágico de RFC 8446.
- `ParseKEXINIT` y `NegotiateKEX`: se mueve aquí el parser existente de `probe/ssh.go`.
- QUIC v1 Initial: parseo de la cabecera larga, derivación de claves Initial (sal v1 de RFC 9001 §5.2 con `crypto/hkdf`), retirada de la protección de cabecera (AES-ECB), descifrado AES-128-GCM y parseo de frames `PADDING`, `PING`, `ACK` y `CRYPTO`. Los demás frames se ignoran.
- `CryptoAssembler`: reensambla frames CRYPTO por offset, con un límite de 16 KiB.

La sonda y la captura usan exactamente el mismo código. Cada parser lleva un *fuzz test* (`go test -fuzz`) con un corpus de handshakes reales de Chrome, Firefox, curl, OpenSSH y Cloudflare.

*Alternativa descartada:* gopacket con sus capas TLS. Añade una dependencia grande, no analiza QUIC Initial y su backend pcap requiere cgo en Unix.

### D2. Sondeo QUIC con la stdlib, sin completar el handshake
El sondeo sigue estos pasos:
1. `tls.QUICClient` genera el ClientHello con `CurvePreferences` híbrido primero, `NextProtos: h3`, `MinVersion: TLS13` y parámetros de transporte mínimos (`initial_source_connection_id` y `max_idle_timeout`).
2. Se toma el `QUICWriteData` de nivel Initial y se arma a mano el paquete Initial con un DCID aleatorio de 8 bytes. Como el ClientHello con ML-KEM ocupa unos 1,5 KB, se reparte en dos datagramas de al menos 1200 bytes cada uno.
3. Se envía por `net.DialUDP` y se descifra el Initial del servidor con las claves de servidor.
4. Se reensambla CRYPTO, se extrae el ServerHello y se cierra sin responder.

El paquete Retry se valida con la etiqueta de integridad de RFC 9001 §5.8 y se reintenta una vez. Version Negotiation sin v1 termina en `desconocido`. Se aplica el mismo semáforo (8), timeout (3 s) y caché que en TLS, con la clave de caché `host:puerto/transporte`.

*Alternativa descartada:* quic-go. Es una dependencia grande, completa el handshake (más tráfico) y no aporta nada para conocer el grupo elegido.

### D3. Backends de captura sin cgo
| SO | Mecanismo | Permiso que se comprueba |
|---|---|---|
| macOS | `/dev/bpfN` vía `golang.org/x/sys/unix` (`BIOCSETIF`, `BIOCIMMEDIATE`, `BIOCSBLEN` de 2 MiB, `BIOCSETF`), un descriptor por interfaz y DLT `EN10MB`, `NULL` y `RAW` (para `utun`) | `open` de `/dev/bpf*`: si falla con `EACCES`, no disponible |
| Linux | `socket(AF_PACKET, SOCK_DGRAM, ETH_P_ALL)` en todas las interfaces (paquetes L3, dirección por `pkttype`) con filtro BPF clásico por `SO_ATTACH_FILTER` | `EPERM` al crear el socket: falta `cap_net_raw` |
| Windows | `wpcap.dll` de `%SystemRoot%\System32\Npcap` cargada con `windows.LoadDLL` y llamada con `SyscallN` (`pcap_findalldevs`, `pcap_open_live`, `pcap_setfilter`, `pcap_next_ex`) | DLL ausente: Npcap no instalado. Error al abrir el adaptador: modo "solo administradores" |

Todos implementan la misma interfaz `capture.Source` (`Open`, `ReadPacket`, `Close`, `LinkType`). El código específico de cada SO va en archivos con build tags, igual que `dnscache_windows.go`.

*Alternativa descartada:* un binario separado con build tag `capture`. Duplica artefactos de release, y el riesgo de privacidad ya está controlado con el opt-in y el procesamiento solo en memoria.

### D4. Filtro en kernel y vía rápida en espacio de usuario
- **Filtro en kernel:** solo TCP hacia o desde los puertos TLS y SSH configurados con carga útil mayor que cero, y UDP hacia o desde los puertos QUIC cuyo primer byte sea de cabecera larga Initial (`udp[8] & 0xf0 == 0xc0`).
- **QUIC:** queda casi sin ruido porque los paquetes de cabecera larga solo aparecen en el handshake.
- **TCP:** los segmentos de continuación de un ClientHello no tienen marca reconocible, así que el kernel no puede filtrarlos. En espacio de usuario, un segmento cuyo flujo no esté en la tabla de "flujos en handshake" y que no empiece por `0x16 0x03` ni por `SSH-` se descarta tras leer solo las cabeceras IP y TCP (una búsqueda en mapa).
- **Fin de un flujo:** se retira de la tabla al extraer ServerHello y ClientHello, o tras 10 s.
- **Interfaces elegibles:** las que están activas, no son de loopback y tienen dirección IP, incluidas las VPN (`utun`, `tun`, `wg`).
- **Coste visible:** se mide paquetes por segundo y descartes. Si se supera un umbral sostenido (5 % de CPU de un núcleo, ver tareas de medición), el estado de captura muestra un aviso.

### D5. Correlación de flujos con procesos
- `sockets.Poller` guarda un índice de los sockets vivos de la última lectura, con la clave `(transporte, IP:puerto local, IP:puerto remoto)` → `(PID, app)`.
- Expone `Lookup(flow)` y `RequestPoll()`, limitado a una lectura extra por segundo con un `time.Ticker` de *token bucket*.
- El `coordinator` recibe observaciones por un canal:
  - Busca la conexión en el índice. Si no la encuentra, llama a `RequestPoll()` y deja la observación en una cola de pendientes durante 30 s.
  - Al expirar sin coincidencia, la registra con la app `sin atribuir`.
- En Windows, el índice UDP solo tiene puerto local y PID, y la búsqueda QUIC se hace por puerto local. La conexión se crea a partir del flujo capturado, que aporta la dirección remota.
- La clave de historial de conexiones pasa a ser `(app, IP remota, puerto remoto, transporte)`.

### D6. Modelo y reglas de veredicto
- `model.Observation{Transport, TLSVersion, OfferedGroups, KeyShareGroups, ClientOfferedPQC, SelectedGroup, SSHClientKEX, SSHServerKEX, SelectedKEX, SNI, ECH, Partial, ObservedAt}`.
- `Connection` gana los campos `Transport`, `LocalPort`, `Observation` (la última completa), `ObservedHandshakes` y `Evidence`.
- `model.Decide(server ServerState, client ClientCapability, obs *Observation, probe *ProbeResult)` implementa la tabla ordenada de `pqc-verdict`. `Combine` sigue existiendo para la evidencia estimada.
- La capacidad del cliente observada se agrega en el `store` por `(ejecutable, protocolo)`, donde QUIC cuenta como TLS, y tiene prioridad sobre la del `Detector`.
- El SNI observado se asigna a la conexión cuyo flujo lo transportó, no a toda la IP. Una IP de CDN atiende muchos nombres. Al resolver por IP, solo se usa como candidato cuando la IP no tiene otro nombre.

### D7. Confirmación de downgrade
Cuando se observa una oferta PQC con grupo clásico, el `coordinator` dispara un sondeo de la misma IP con el SNI observado y el mismo transporte. Si el resultado en caché usó otro SNI, se ignora la caché. Mientras ese sondeo está pendiente, el veredicto es `sin-pqc-proveedor` con evidencia `observada`. Se asigna `posible-downgrade` solo si el sondeo devuelve `pqc`. Sondear la misma IP, y no el nombre, reduce los falsos positivos por balanceadores con nodos heterogéneos.

### D8. CBOM CycloneDX 1.6 escrito a mano
- **Estructuras:** structs propias en `internal/server/cbom.go`, solo con los campos usados: `metadata`, `components` con `cryptoProperties` (`algorithmProperties`, `protocolProperties` y `certificateProperties`) y `dependencies`.
- **`bom-ref` deterministas:**
  - `app:<sha256(ruta)[:12]>`;
  - `alg:<nombre>`;
  - `proto:<transporte>:<host>:<puerto>:<versión>`;
  - `cert:<sha256 DER>`. Para esto se añade la huella SHA-256 a `CertInfo`.
- **Niveles cuánticos:** una tabla en `internal/model` asigna nivel 0 a los grupos clásicos, 3 a los híbridos con ML-KEM-768 y 5 a SecP384r1MLKEM1024. sntrup761 queda sin nivel, con la propiedad `pqc-monitor:pqc`.
- **Validación:** prueba golden en Go y un paso de CI que valida la salida con `cyclonedx-cli validate --input-version v1_6`.

*Alternativa descartada:* `CycloneDX/cyclonedx-go`. Es una dependencia en tiempo de ejecución para unas 200 líneas de structs.

### D9. Cambio de restricción, consentimiento y CLI
- `openspec/config.yaml`, README y ayuda cambian "sin captura de paquetes" por "captura opt-in solo de handshakes, en memoria y sin elevación".
- **Consentimiento:** la GUI lo pide en la primera activación de cada sesión mediante un modal del frontend. El binding `SetCapture(enabled bool) (CaptureStatus, error)` y el evento `capture-status` mantienen la UI sincronizada. En `--web`, se usa `POST /api/capture`, protegido por el token existente.
- **CLI:**
  - `--fail-on` valida los veredictos contra la enumeración de `model` antes de arrancar y produce el código 3.
  - `--duration` repite `pollAndEnrichOnce` al intervalo configurado durante el periodo.
  - `--cbom` comparte el ciclo con `--json`.
  - `probe` acepta varios hosts y los sondea en paralelo a través del `Scheduler`.

## Risks / Trade-offs

- **[CPU con mucho tráfico por 443]** El kernel no puede descartar los segmentos TCP de datos de aplicación. → Vía rápida con descarte por búsqueda en mapa (D4), buffers BPF de 2 MiB, medición de paquetes por segundo y aviso en la UI. La captura es opt-in.
- **[ClientHello permutado o con ECH]** Chrome permuta el orden de las extensiones y puede usar ECH. → Reensamblado completo antes de analizar. Con ECH se marca el SNI externo (spec `passive-capture`).
- **[Falsos `posible-downgrade`]** Pueden deberse a proxies de inspección TLS corporativos o a balanceadores heterogéneos. → Confirmación contra la misma IP con el mismo SNI (D7). El mensaje de acción nombra estas causas. Un proxy de inspección es en sí un hallazgo válido.
- **[UDP bloqueado o filtrado]** → El sondeo QUIC termina en `desconocido` con el motivo y no afecta al resultado TCP.
- **[MTU baja en VPN]** Los datagramas de 1200 bytes pueden fragmentarse o perderse. → Se reintenta dos veces y el motivo se muestra.
- **[Windows sin Npcap]** QUIC no es visible en Windows sin captura. → Se documenta en la ayuda (spec `connection-discovery`). La licencia de Npcap no permite redistribuirlo, así que el usuario lo instala por su cuenta.
- **[Superficie de ataque del parser]** Los paquetes capturados son entrada hostil. → Parsers puros con límites de longitud explícitos, *fuzzing* en CI y sin reflexión ni asignaciones proporcionales a longitudes declaradas sin comprobar.
- **[Uso indebido como sniffer]** → Solo se extraen los campos listados en la spec. No hay ruta de código que guarde cargas útiles, y una prueba verifica que no se crean archivos durante la captura.

## Migration Plan

1. Los nuevos campos del JSON son aditivos (`transport`, `local_port`, `evidence`, `observation` y `capture`). El nuevo valor `posible-downgrade` se anuncia como **BREAKING** en las notas de la release.
2. CSV: las columnas `transporte` y `evidencia` se añaden al final para no romper lectores posicionales. Se regeneran las golden de exportación.
3. Sin `--capture`, el comportamiento es el del MVP1 más QUIC en macOS y Linux. Si hay problemas, se puede volver atrás desactivando la captura sin cambiar el binario.

## Open Questions

- Umbral exacto del aviso de CPU: se fijará con las mediciones de la tarea de rendimiento. No cambia la spec.
- Si conviene añadir un *ring* `TPACKET_V3` en Linux: solo si la medición con `recvfrom` supera el umbral.
