# Proposal

## Why

En macOS y Linux muchas conexiones aparecen con el nombre `invalid2.invalid ≈`. Son IPs de Google para las que no se capturó el SNI (la conexión ya estaba abierta al iniciar la captura) y que no tienen PTR. Entonces el sondeo sin SNI recibe el certificado de relleno de los frontales de Google (`CN=invalid2.invalid`, `OU=No SNI provided - please fix your client.`), y la herramienta lo muestra como si fuera el nombre del destino. El resultado es un nombre falso, que contradice el principio de honestidad del proyecto.

Además, fuera de Windows no existe ninguna fuente de nombres con confianza alta salvo el SNI. La captura pasiva ya ve el tráfico de la máquina, así que observar las respuestas DNS permite nombrar con confianza alta los destinos cuya resolución ocurre mientras la captura está activa, en los tres sistemas operativos.

## What Changes

- La captura pasiva (opt-in) observa también las consultas y respuestas DNS sin cifrar (UDP y TCP, puerto 53). Solo se extraen el nombre consultado y las direcciones A/AAAA de la cadena de respuesta; nada más del paquete.
- Una respuesta solo se acepta si corresponde a una consulta saliente observada: mismo identificador, servidor, puertos y nombre, dentro de 5 s. Así se ignoran las respuestas no solicitadas o falsificadas.
- Nueva fuente de nombre `dns-observado`, con confianza alta. Su prioridad queda por debajo de `sni-observado` y por encima de `dns-cache`, `ptr` y `certificado`.
- Las asociaciones IP → nombre se guardan solo en memoria, con un límite de entradas y de antigüedad, y se borran al detener la captura. Nunca se exportan nombres consultados que no correspondan a una conexión del inventario.
- Los nombres de certificado (y de DNS observado) que pertenezcan a dominios reservados que nunca resuelven en Internet (`.invalid`, `.test`, `.example`, `.localhost`, `.local`) se descartan, en lugar de mostrarse como nombre del destino.
- Se actualizan la descripción del alcance de la captura (contexto del proyecto, README y ayuda) y el texto de procedencia de las exportaciones para incluir la nueva fuente.

## Capabilities

### New Capabilities

_Ninguna._

### Modified Capabilities

- `passive-capture`: el requisito "Solo metadatos de handshake" se amplía para permitir el nombre consultado y las direcciones de las respuestas DNS. Se añade el requisito de nombres desde respuestas DNS observadas, con correlación consulta-respuesta, retención en memoria y límites. Esta capacidad la introduce el cambio en curso `add-quic-passive-capture-cbom`, que MUST archivarse antes que este.
- `connection-discovery`: el requisito "Resolución de nombre de host con nivel de confianza" incorpora la fuente `dns-observado`, su prioridad, el descarte de nombres de dominios reservados y el comportamiento ante IPs compartidas por varios nombres.

## Impact

- `internal/capture`: filtros BPF (`BuildBPFFilter`, compartido por macOS y Linux) y expresión Npcap (`buildNpcapFilterExpr`, Windows); nuevo parser DNS con límites contra paquetes manipulados; seguimiento de consultas pendientes; nuevo canal de observaciones DNS en `Manager`.
- `internal/names`: almacén en memoria de nombres observados en `Resolver`, consulta prioritaria en `Resolve` y filtro de dominios reservados en `FromCertificate` y en la validación de nombres.
- `internal/model`: nueva constante `NameSourceDNSObservado`.
- `internal/store`: rango de la nueva fuente en `nameSourceRank` y aplicación sin reemplazar nombres de igual rango.
- `cmd/pqc-monitor/coordinator.go`: consumo de observaciones DNS.
- `internal/server/export.go`, `README.md`, `openspec/config.yaml`: textos de alcance y procedencia.
- Sin dependencias nuevas. Sin cambios en los permisos requeridos: se usa el mismo dispositivo de captura.
- Dependencia de orden: archivar `add-quic-passive-capture-cbom` antes que este cambio, porque ambos modifican `connection-discovery` y este modifica `passive-capture`.
