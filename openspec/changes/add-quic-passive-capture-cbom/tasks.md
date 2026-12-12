# Tasks

## 1. Restricciones del proyecto y base

- [x] 1.1 Actualizar `openspec/config.yaml`: "sin captura de paquetes" pasa a "sin captura de paquetes por defecto; captura opt-in solo de metadatos de handshake, en memoria y sin elevación" (design D9). Verificar con `openspec instructions proposal --json` que el `context` devuelto incluye el nuevo texto.
- [x] 1.2 Crear el paquete `internal/handshake` y mover a él el parser de `KEXINIT` desde `internal/probe/ssh.go`, junto con sus fixtures y tests, sin cambiar su comportamiento. Verificar que `go test ./internal/probe/... ./internal/handshake/...` pasa sin cambios en las aserciones.

## 2. Parsers de handshake (`internal/handshake`)

- [x] 2.1 Implementar `ParseClientHello`: versión, `supported_groups`, grupos de `key_share`, SNI, presencia de ECH y `ClientOfferedPQC` según la lista de grupos de `model`. Verificar con tests de tabla sobre fixtures binarios reales de Chrome (extensiones permutadas), Firefox, curl y Go en `testdata/`.
- [x] 2.2 Implementar `ParseServerHello` con detección de HelloRetryRequest por `random` y lectura del grupo elegido en `key_share`, incluido TLS 1.2 sin `supported_versions`. Verificar con fixtures de Cloudflare (X25519MLKEM768), de un servidor solo X25519, de un HRR y de un TLS 1.2.
- [x] 2.3 Implementar `NegotiateKEX(clientKEX, serverKEX)` según RFC 4253 §7.1. Verificar con un test que cubre el primer algoritmo común, que no haya ninguno común y el caso de `mlkem768x25519-sha256` en primera posición.
- [x] 2.4 Implementar el parseo de la cabecera larga QUIC v1, la derivación de claves Initial con `crypto/hkdf`, la retirada de la protección de cabecera y el descifrado AES-128-GCM. Verificar con los vectores de prueba del apéndice A de RFC 9001 (Initial de cliente y de servidor).
- [x] 2.5 Implementar el parseo de frames (`PADDING`, `PING`, `ACK`, `CRYPTO`) y el `CryptoAssembler` por offset con un límite de 16 KiB. Verificar con un test de frames desordenados en dos paquetes y otro que supera el límite y se descarta.
- [x] 2.6 Añadir *fuzz tests* para cada parser con el corpus de `testdata/` y un job de CI que ejecute `go test -fuzz` 60 s por parser. Verificar que el job pasa en verde y que ningún parser entra en pánico.

## 3. Modelo y veredictos (`internal/model`)

- [x] 3.1 Añadir `Transport`, `LocalPort`, `Observation`, `ObservedHandshakes` y `Evidence` a `Connection`, `Transport` a `ProbeResult`, la huella SHA-256 a `CertInfo` y el estado de captura a `Snapshot`. Verificar con el test de ida y vuelta JSON actualizado.
- [x] 3.2 Añadir el veredicto `posible-downgrade` con su etiqueta, su acción recomendada y su lugar en `Severity` (tras `sin-cifrar`). Añadir también la confianza de cliente `observada`. Verificar con tests de tabla de "Acción recomendada" y "Veredicto agregado por aplicación", incluido el escenario de downgrade frente a legacy.
- [x] 3.3 Implementar `Decide(server, client, obs, probe)` con las reglas ordenadas de "Veredicto con negociación observada" y "Detección de posible downgrade" (TLS y SSH). Verificar con un test de tabla que cubre cada escenario de ambos requisitos y del requisito "Evidencia del veredicto".
- [x] 3.4 Actualizar las etiquetas honestas: "Protegida (confirmada)" y "Protegida (probable)". Añadir el desglose de confirmadas y el conteo de `posible-downgrade` al resumen. Verificar con tests de los escenarios de "Lenguaje honesto" y "Tarjetas de resumen".
- [x] 3.5 Añadir la tabla de niveles cuánticos NIST por grupo o KEX (0 clásico, 3 ML-KEM-768, 5 ML-KEM-1024, sin nivel para sntrup761). Verificar con un test de tabla.

## 4. Descubrimiento de QUIC y correlación (`internal/sockets`)

- [x] 4.1 Leer sockets UDP conectados hacia los puertos QUIC configurados en macOS y Linux, con transporte `quic`, el mismo filtro de loopback y la clave de historial con transporte. Verificar con tests de `ConnLister` inyectado (QUIC y TCP al mismo destino, socket sin remoto, loopback) y ejecutando `--json` en macOS con Chrome usando HTTP/3.
- [x] 4.2 En Windows, leer la tabla UDP solo para el índice por puerto local y PID, sin crear conexiones. Verificar con un test de `ConnLister` inyectado y con el CI de Windows.
- [x] 4.3 Mantener el índice de sockets vivos por `(transporte, local, remoto)` y exponer `Lookup(flow)` y `RequestPoll()`, limitado a una lectura extra por segundo. Verificar con tests de atribución y de una ráfaga de diez solicitudes con un reloj inyectado.

## 5. Sondeo QUIC (`internal/probe`)

- [x] 5.1 Implementar `ProbeQUIC` según design D2: ClientHello con `tls.QUICClient`, Initial repartido en datagramas de al menos 1200 bytes, descifrado de la respuesta, extracción del grupo y cierre. Verificar con un respondedor QUIC de prueba en `testdata` basado en `tls.QUICServer` (uno con X25519MLKEM768 y otro solo con X25519) que comprueba el estado `pqc` o `clasico`.
- [x] 5.2 Manejar Retry (validación de la etiqueta de integridad y un único reintento), Version Negotiation sin v1 y el timeout con dos reintentos. Verificar con tests del respondedor de prueba para cada caso y el motivo esperado.
- [x] 5.3 Integrar QUIC en el `Scheduler`: lista `QUICPorts`, selección por transporte, clave de caché con transporte y `ProbeManual` con opción QUIC. Verificar con tests de selección, de la caché separada TCP/QUIC y de la prueba manual QUIC.
- [x] 5.4 Añadir una prueba de integración opcional (build tag `integration`) contra `cloudflare.com:443` por QUIC. Verificar ejecutándola manualmente y anotando el grupo obtenido en la descripción del PR.

## 6. Captura pasiva (`internal/capture`)

- [x] 6.1 Definir `capture.Source`, el gestor (`Start`, `Stop`, `Status` con `desactivada`, `activa` y `no-disponible`, interfaces y motivo) y la tabla de flujos con la vía rápida, los límites de 16 KiB por dirección y la expiración de 10 s (design D4). Verificar con tests que alimentan paquetes desde fixtures en memoria: ClientHello partido en dos segmentos, segmentos fuera de orden, flujo que expira y descarte de datos de aplicación.
- [x] 6.2 Implementar el extractor que emite observaciones (TLS, SSH y QUIC Initial) a partir de los flujos, con observación parcial si falta el ServerHello. Verificar con tests de los escenarios de "Negociación observada", "Reensamblado" y "Handshake incompleto".
- [x] 6.3 Implementar el backend macOS (`/dev/bpf*` vía `x/sys/unix`, un descriptor por interfaz y DLT `EN10MB`, `NULL` y `RAW`) con el filtro de D4. Verificar con un test de unidad del parser de cabeceras `bpf_hdr` y, manualmente en macOS con `access_bpf`, que se observa el handshake de `curl https://cloudflare.com` sin diálogos de privilegios.
- [ ] 6.4 Implementar el backend Linux (`AF_PACKET` `SOCK_DGRAM`, `SO_ATTACH_FILTER` y dirección por `pkttype`) con el error `no-disponible` ante `EPERM`. Verificar con un test en el CI de Ubuntu que espera `no-disponible` sin `cap_net_raw` y una prueba manual con `setcap cap_net_raw+ep`.
- [ ] 6.5 Implementar el backend Windows (`wpcap.dll` de Npcap cargada dinámicamente con `SyscallN`, sin cgo) con los motivos "Npcap no instalado" y "Npcap restringido a administradores". Verificar con un test en el CI de Windows que espera `no-disponible` sin Npcap y una prueba manual con Npcap instalado.
- [x] 6.6 Garantizar la privacidad. Verificar con un test que ejecuta una captura simulada con `os.TempDir` y el directorio de trabajo vigilados y comprueba que no se crea ningún archivo, y con una revisión que confirme que ningún tipo de observación contiene cargas útiles.

## 7. Integración en el coordinador y el store

- [x] 7.1 Conectar el canal de observaciones al `coordinator`: búsqueda en el índice, `RequestPoll()`, cola de pendientes de 30 s, conexiones "sin atribuir" y creación de conexiones QUIC desde flujos en Windows (D5). Verificar con tests del `coordinator` usando un `Poller` y una fuente de captura falsos.
- [x] 7.2 Asignar el SNI observado por conexión con fuente `sni-observado` (y como candidato por IP solo si no hay otro nombre), marcando ECH. Usarlo en los sondeos posteriores. Verificar con tests del escenario de destino detrás de CDN y de ECH.
- [x] 7.3 Agregar en el `store` la capacidad observada del cliente por `(ejecutable, protocolo)` con prioridad sobre el `Detector`. Verificar con tests de los escenarios de "Capacidad observada del cliente".
- [x] 7.4 Implementar la confirmación de downgrade (D7): sondeo de la misma IP con el SNI observado y el mismo transporte, ignorando la caché si el SNI difiere. Verificar con un test que pasa de `sin-pqc-proveedor` a `posible-downgrade` al llegar el sondeo `pqc`.

## 8. Interfaz (`web/static`, `cmd/pqc-monitor/desktop.go`, `internal/server`)

- [x] 8.1 Añadir el binding `SetCapture`, el evento `capture-status` y `POST /api/capture` (con token), junto con el indicador, el interruptor y el modal de consentimiento de la primera activación. El modal muestra las instrucciones de permiso por SO sin ejecutar nada. Verificar con tests de `internal/server` (token requerido) y una prueba manual en macOS de activar, desactivar y del estado `no-disponible`.
- [x] 8.2 Añadir la columna de transporte, la marca de evidencia "observado", el detalle con los grupos ofrecidos y el elegido, el filtro "posible downgrade" y las tarjetas de protegidas confirmadas y downgrade. Verificar manualmente con un snapshot de prueba cargado en modo `--web` que cubre cada escenario de `monitor-ui`.
- [x] 8.3 Añadir la opción QUIC a la prueba manual (GUI y `/api/probe`). Verificar con un test de `internal/server` y una prueba manual contra `cloudflare.com`.
- [x] 8.4 Actualizar la ayuda: estimado frente a observado, captura opt-in, QUIC (con la limitación de Windows), permisos por SO y leyenda con `posible-downgrade`. Verificar revisando la pestaña Ayuda frente al requisito "Ayuda integrada".

## 9. Exportación CBOM (`internal/server/cbom.go`)

- [x] 9.1 Implementar el generador CycloneDX 1.6 (D8): `metadata`, aplicaciones, algoritmos, protocolos (QUIC como `tls` con propiedad de transporte), certificados, dependencias, `bom-ref` deterministas y orden estable. Verificar con un test golden `testdata/export.cdx.json.golden` y un test de determinismo entre dos exportaciones.
- [x] 9.2 Añadir un job de CI que genera el CBOM de un snapshot fijo y lo valida con `cyclonedx-cli validate --input-version v1_6`. Verificar que el job pasa en verde.
- [x] 9.3 Añadir la exportación CBOM a `SaveExport` (diálogo nativo con `.cdx.json`), a `/api/export?format=cbom` y al botón de la GUI. Añadir las columnas `transporte` y `evidencia` al final del CSV. Verificar regenerando las golden de CSV, JSON y Markdown y con tests de `internal/server`.

## 10. CLI (`cmd/pqc-monitor`)

- [x] 10.1 Añadir `--capture`, `--quic-ports`, `--cbom`, `--fail-on` y `--duration` con su validación (`--json` y `--cbom` excluyentes, veredictos conocidos, puertos válidos y duración no negativa). Verificar con tests de `parseFlags` para cada error y su código distinto de 0 y de 3.
- [x] 10.2 Implementar `--duration` y `--cbom` sobre el ciclo de `--json`, con la captura activa durante el periodo. Implementar también el código 3 de `--fail-on`. Verificar con tests de `run` usando un `coordinator` falso para los escenarios de "Código de salida por veredicto" y "CBOM por la salida estándar".
- [x] 10.3 Extender `probe` a varios hosts con `--quic`, `--json` y `--fail-on`, calculando el veredicto con cliente `desconocido`. Verificar con tests de `runProbeCmd` para el escenario de servidores propios en CI.

## 11. Documentación y verificación integral

- [x] 11.1 Actualizar el README: limitaciones (negociación observada solo con captura, QUIC en Windows solo con captura), guía de permisos de captura por SO, CBOM, `--fail-on` con un ejemplo de GitHub Actions y la tabla de flags. Verificar ejecutando tal cual los comandos de ejemplo del README.
- [ ] 11.2 Medir el coste de la captura en macOS y Linux con una descarga sostenida por 443 (`curl` de un archivo de 1 GB) y fijar el umbral del aviso de CPU de D4. Verificar anotando paquetes por segundo, CPU y descartes en el PR, y comprobando que el aviso aparece por encima del umbral.
- [x] 11.3 Prueba de extremo a extremo en macOS con `access_bpf`. Pasos: iniciar la app con `--capture`, abrir Chrome con un sitio HTTP/3 y otro HTTP/2, ejecutar `ssh` contra un servidor OpenSSH 10 y exportar el CBOM. Verificar que hay conexiones QUIC, veredictos `protegida` con evidencia `observada`, un SNI `sni-observado` donde antes había PTR y que el CBOM valida.
- [ ] 11.4 Ejecutar `openspec validate add-quic-passive-capture-cbom --strict` y `go vet ./... && go test ./...` en la matriz de CI. Verificar que todo pasa en verde.

## Workflow follow-up

- Archivar el cambio con `openspec-archive-change` cuando las tareas estén completas y revisadas.
- Abrir cambios separados para la detección de clientes Electron y bibliotecas TLS embebidas, STARTTLS, ajustes persistentes en la GUI y el modo flota.
