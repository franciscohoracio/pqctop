# Tasks

## 1. Dominios reservados y nueva fuente de nombre

- [x] 1.1 Añadir `model.NameSourceDNSObservado = "dns-observado"` y verificar con `go build ./...`.
- [x] 1.2 Implementar `names.IsReservedName` (`.invalid`, `.test`, `.example`, `.localhost`, `.local`, sin distinguir mayúsculas y con o sin punto final) y aplicarlo en `FromCertificate`, la caché DNS de Windows y la validación de PTR (D6). Verificar con tests en `internal/names/resolver_test.go`: `invalid2.invalid` da un nombre vacío, `[host.test, api.example.com]` da `api.example.com`, y `example.com` y `foo.local.example.com` no se descartan.
- [x] 1.3 Actualizar `nameSourceRank` y `shouldReplaceName` en `internal/store/store.go` (D7). Verificar con tests en `internal/store/store_test.go`: `dns-observado` reemplaza a `certificado`, `ptr` y `dns-cache`; no reemplaza a `sni-observado`; y no reemplaza a otro `dns-observado`.

## 2. Parser DNS y correlación

- [x] 2.1 Implementar en `internal/capture/dns.go` el parser de mensajes DNS con los límites de D2 (saltos de puntero ≤ 16 y solo hacia atrás, nombre ≤ 255 octetos, ≤ 64 registros, `QDCOUNT == 1`, solo tipos A/AAAA en la pregunta y solo CNAME/A/AAAA en la respuesta, cadena de CNAME desde el nombre de la pregunta). Verificar con tests de tabla: respuesta con CNAME, dirección fuera de la cadena, puntero en bucle, puntero hacia delante, nombre de 256 octetos, mensaje truncado, NXDOMAIN, y TCP con el mensaje completo frente a uno partido.
- [x] 2.2 Añadir `FuzzParseDNS` a `internal/capture/fuzz_test.go`, con semillas de respuestas reales y malformadas. Verificar con `go test -run=^$ -fuzz=FuzzParseDNS -fuzztime=60s ./internal/capture` sin fallos.
- [x] 2.3 Implementar el `dnsTracker` en el `Extractor`: consultas salientes indexadas por extremos, ID y transporte; ventana de 5 s; tope de 1024 con expulsión de la más antigua contada como descarte; limpieza en `Expire` (D3). Verificar con tests: una respuesta con su consulta se acepta, sin consulta se descarta, con ID u otro nombre se descarta, a los 6 s se descarta, y la consulta 1025 expulsa a la primera.
- [x] 2.4 Integrar el parser y el tracker en `Extractor.ProcessPacket` para UDP/TCP con puerto 53 y exponer `Manager.DNSAnswers()`, con un búfer de 256 y descarte contado (D4). Verificar con un test en `internal/capture/capture_test.go` que inyecta una consulta y su respuesta mediante un `SourceFactory` falso y recibe un `DNSAnswer` con el nombre y la IP.

## 3. Filtros de captura

- [x] 3.1 Ampliar `BuildBPFFilter` con UDP y TCP de puerto origen o destino 53, en IPv4/IPv6 y Ethernet/NULL/RAW (D1). Verificar con tests en `internal/capture/harden_test.go` o `capture_test.go`, que ejecutan el programa BPF sobre paquetes sintéticos: acepta la consulta y la respuesta DNS en los tres tipos de enlace, rechaza UDP 5353 y sigue aceptando TLS/QUIC como antes.
- [x] 3.2 Ampliar `buildNpcapFilterExpr` con `((udp or tcp) and port 53)`. Verificar con un test de la expresión generada en `internal/capture/source_windows_test.go`, ejecutado en el CI de Windows.

## 4. Resolver y coordinador

- [x] 4.1 Implementar `Resolver.AddObserved` y `Resolver.ClearObserved`, con retención de 30 min, tope de 4096 IPs con expulsión por `lastSeen` y descarte de nombres inválidos o reservados; consultar este almacén al principio de `Resolve` (D5). Verificar con tests en `internal/names/resolver_test.go`, con reloj falso: el nombre observado prevalece sobre PTR y caché, caduca a los 30 min, gana el último nombre de una IP, la IP 4097 expulsa a la más antigua y `ClearObserved` lo borra todo.
- [x] 4.2 Consumir `DNSAnswers()` en `runObservationLoop`, llamando a `AddObserved` y `SetHostname` con `dns-observado`/alta, y llamar a `ClearObserved` al detener la captura (D8). Verificar con tests en `cmd/pqc-monitor/coordinator_test.go`: una conexión con nombre `certificado` pasa a `dns-observado`; una conexión nueva hacia la IP obtiene el nombre en `enrich` y el sondeo recibe ese SNI; un nombre sin conexión no aparece en el snapshot; y tras detener la captura `Resolve` ya no devuelve el nombre.

## 5. Documentación y textos

- [x] 5.1 Actualizar el alcance de la captura ("metadatos de handshake y respuestas DNS sin cifrar") en `README.md` (características, tabla de flags y sección de permisos, con las limitaciones de DoH/DoT y de las resoluciones anteriores a la captura), en `openspec/config.yaml` y en el texto de consentimiento y diagnóstico de la GUI en `web/static`. Verificar con `grep -rn "metadatos de handshake" README.md web/static openspec/config.yaml`: cada aparición menciona el DNS o tiene motivo para no hacerlo.
- [x] 5.2 Incluir `dns-observado` en el texto de procedencia de nombres de `internal/server/export.go` (Markdown/CSV). Verificar con el test de exportación existente en `cmd/pqc-monitor/desktop_test.go` o `internal/store/provenance_test.go`, ampliado para buscar la nueva fuente.

## 6. Verificación integral

- [x] 6.1 Ejecutar `go vet ./... && go test ./...` y `openspec validate add-passive-dns-naming --strict`. Verificar que todo pasa (la nota informativa sobre `passive-capture` desaparece al archivar antes `add-quic-passive-capture-cbom`).
- [x] 6.2 Prueba manual en macOS con la captura activa: abrir `https://www.youtube.com` en Chrome y comprobar en la GUI que las conexiones a IPs de Google muestran nombres reales sin `≈` y que no queda ninguna `invalid2.invalid`. Anotar el resultado en el PR.

## Workflow follow-up

- Archivar `add-quic-passive-capture-cbom` antes que este cambio.
- Archivar este cambio cuando la revisión lo apruebe y comprobar que `openspec/specs/passive-capture` y `openspec/specs/connection-discovery` incluyen los requisitos nuevos.
