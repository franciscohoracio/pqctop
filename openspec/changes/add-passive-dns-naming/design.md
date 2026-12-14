# Design

## Context

La captura pasiva (`internal/capture`) abre un origen por sistema operativo: `/dev/bpf*` en macOS y `AF_PACKET` en Linux, ambos con un programa BPF clásico que genera `BuildBPFFilter`; y Npcap en Windows, con la expresión de texto de `buildNpcapFilterExpr`. Los paquetes pasan por `ParsePacket` (L2→L4) y por un único `Extractor` que emite `CapturedObservation` por el canal `Manager.Observations()`. El coordinador (`cmd/pqc-monitor/coordinator.go`) consume ese canal y actualiza el `Store`.

Los nombres de host salen de `names.Resolver.Resolve`: primero la caché DNS de Windows (solo en Windows) y después PTR validado. Los resultados de PTR, incluidos los vacíos, se guardan 10 min. Cuando no hay nombre, `applyProbeLocked` usa `names.FromCertificate` con el certificado del sondeo sin SNI. `Store.SetHostname` reemplaza el nombre de una conexión si la nueva fuente tiene rango mayor **o igual** (`nameSourceRank`).

`names` solo depende de `model`; `capture` depende de `handshake`, `model` y `sockets`. Ninguno de los dos importa al otro.

## Goals / Non-Goals

**Goals:**
- Obtener nombres con confianza alta en macOS y Linux sin pedir permisos nuevos, reutilizando el origen de captura ya abierto.
- Mantener la garantía de "solo metadatos": del DNS solo se extrae lo que hace falta para nombrar destinos.
- Que ninguna respuesta falsificada desde la red local baste para renombrar destinos.

**Non-Goals:**
- Descifrar DoH o DoT, ni leer cachés de resolutores locales (mDNSResponder, systemd-resolved, dnsmasq).
- Reensamblar DNS por TCP repartido en varios segmentos. Es poco frecuente: solo ocurre en respuestas truncadas por UDP.
- Volver a sondear destinos que ya se sondearon sin SNI cuando más tarde aparece su nombre DNS. Los sondeos siguientes usan el nombre por el flujo existente de `enrich`.
- mDNS (puerto 5353) y LLMNR.

## Decisions

### D1. Filtro de captura: puerto 53 en ambos sentidos
Se añade a `BuildBPFFilter` una rama para UDP y TCP con puerto origen **o** destino 53, en IPv4 e IPv6 y para los tres tipos de enlace. En Windows se añade `or ((udp or tcp) and port 53)` a la expresión Npcap. Hacen falta las dos direcciones porque la correlación (D3) necesita ver la consulta.
*Alternativa descartada:* capturar solo respuestas (puerto origen 53). Es más barato, pero obliga a aceptar respuestas no solicitadas.

### D2. Parser DNS propio en `internal/capture/dns.go`
Es un parser mínimo, sin dependencias. Lee la cabecera (ID, QR, RCODE, contadores), una única pregunta (`QDCOUNT == 1`, tipo A o AAAA) y la sección de respuesta, de la que solo conserva CNAME, A y AAAA. La descompresión de nombres limita el número de saltos de puntero (≤ 16), exige que cada puntero apunte hacia atrás dentro del mensaje, limita el nombre a 255 octetos y procesa como máximo 64 registros. En TCP solo se analiza un segmento que contenga el prefijo de 2 octetos y el mensaje completo. La función nunca reserva memoria proporcional a valores leídos del paquete y, como el resto del extractor, se ejecuta dentro de `processPacketSafe`, que ya recupera los pánicos.
*Alternativa descartada:* `golang.org/x/net/dns/dnsmessage`. Añade una dependencia nueva, en contra de la restricción de dependencias mínimas.

### D3. Correlación consulta-respuesta
Un `dnsTracker`, propiedad del `Extractor` (que corre en una sola goroutine y por eso no necesita bloqueo), guarda las consultas salientes indexadas por `(cliente IP:puerto, servidor IP:puerto, ID, transporte)`, junto con el nombre en minúsculas y la hora. "Saliente" significa que la IP origen pertenece a `LocalIPs` y el puerto destino es 53. Una respuesta se acepta si su clave invertida existe, el nombre coincide, no han pasado más de 5 s y `RCODE == 0`. La entrada se elimina al aceptar la respuesta o al expirar. El tope es de 1024 entradas: al llenarse se descarta la más antigua y se suma al contador de descartados. Con esto, falsificar una respuesta exige un atacante que vea la consulta, igual que con un resolutor normal.

### D4. Canal de salida separado
`Manager` expone `DNSAnswers() <-chan DNSAnswer` (`Name string`, `Addrs []netip.Addr`, `ObservedAt time.Time`), con un búfer de 256. Si el canal se llena, se descarta la respuesta y se cuenta como descartada, igual que en `emitObservation`. No se reutiliza `CapturedObservation` porque una respuesta DNS no es un flujo atribuible a un proceso.
*Alternativa descartada:* que el `Extractor` llame directamente al `Resolver`. Acoplaría `capture` con `names` y complicaría los tests.

### D5. Almacén de nombres observados en `names.Resolver`
`Resolver.AddObserved(name string, addrs []netip.Addr, at time.Time)` normaliza y valida el nombre (`IsValidDNSName` y D6). Para cada IP guarda `{name, lastSeen}`. Si la IP ya existe, el nombre se sustituye por el más reciente (las conexiones nuevas usan la última resolución). Las entradas caducan a los 30 min de su `lastSeen`. Con 4096 IPs se expulsa la de `lastSeen` más antiguo. `ClearObserved()` lo borra todo y lo llama el coordinador al detener la captura. `Resolve` consulta este almacén **antes** que la caché de Windows y que la caché PTR, y devuelve `NameSourceDNSObservado` con confianza alta.

### D6. Dominios reservados
Se añade `names.IsReservedName(h)`, que es verdadero si la última etiqueta es `invalid`, `test`, `example`, `localhost` o `local`. `FromCertificate` salta los SAN reservados y descarta el CN reservado. `AddObserved`, la caché de Windows y la validación de PTR descartan los nombres reservados. El SNI observado no se filtra, por la spec: es el nombre que la aplicación pidió.

### D7. Prioridad y no reemplazo entre nombres DNS observados
`nameSourceRank`: `sni-observado` 5, `dns-observado` 4, `dns-cache` 3, `ptr` 2, `certificado` 1. `shouldReplaceName` sigue usando `>=`, salvo cuando ambas fuentes son `dns-observado`: entonces devuelve falso, para que una conexión no cambie de nombre cada vez que su IP compartida resuelve otro dominio (escenario "IP compartida por varios nombres").

### D8. Consumo en el coordinador
`runObservationLoop` añade un `case` para `DNSAnswers()`. Por cada respuesta llama a `resolver.AddObserved` y, para cada IP, a `st.SetHostname(ip, ResolvedName{dns-observado, alta})`. `SetHostname` ya solo modifica conexiones existentes con esa IP, así que los nombres sin conexión nunca llegan al `Store` (requisito de retención) y las conexiones posteriores los reciben en `enrich` vía `Resolve`.

## Risks / Trade-offs

- [La consulta y la respuesta salen por interfaces distintas, o la consulta va por loopback hacia un resolutor local] → En Linux con systemd-resolved, la consulta de la app va a `127.0.0.53` (loopback, ignorada), pero resolved reenvía la suya por la interfaz física y esa sí se correlaciona. Si el resolutor local usa DoT no se obtiene nada, y queda documentado.
- [Más paquetes capturados y más CPU] → El DNS es tráfico pequeño frente al de 443. Se mide junto con la tarea 11.2 del cambio de captura y se cuenta en las métricas existentes de paquetes por segundo.
- [Privacidad: se observan nombres de dominios a los que nunca se conecta] → Solo en memoria, 30 min como máximo, borrados al detener la captura y nunca en el snapshot ni en las exportaciones (D8).
- [Una IP compartida da a la conexión nueva un nombre "vecino" (por ejemplo, `fonts.gstatic.com` en lugar de `www.google.com`)] → Se acepta: es el mismo comportamiento que la caché DNS de Windows, y el SNI observado siempre prevalece.
- [Paquetes DNS manipulados] → Los límites de D2, la recuperación de pánicos existente y los tests de fuzzing del parser.

## Migration Plan

No hay datos persistentes que migrar. La fuente nueva aparece en la interfaz como un valor más de `name_source`, sin la marca `≈` porque su confianza es alta. Para revertir basta con quitar la rama DNS del filtro: el resto del código queda inactivo sin respuestas DNS.

Orden de archivo: primero `add-quic-passive-capture-cbom` (crea `passive-capture` y modifica `connection-discovery`) y después este cambio.
