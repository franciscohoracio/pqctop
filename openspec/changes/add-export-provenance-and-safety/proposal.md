# Proposal

## Why

Las exportaciones no dicen de dónde salen sus datos. Quien recibe un reporte no puede distinguir una sesión en la que se observaron handshakes reales de otra en la que todo se estimó sondeando servidores.

- **JSON:** `capture.state` refleja el estado **al exportar**, no el de la sesión. Si el usuario activa la captura, observa tráfico y la apaga antes de exportar, el archivo dice `desactivada` aunque contenga conexiones `observada`.
- **Markdown:** el reporte pensado para personas no indica si hubo captura ni cuántas conexiones se observaron. Tampoco tiene una tabla por destino con la evidencia.
- **CSV y CBOM:** traen la evidencia por fila o por protocolo, pero no la fuente ni la confianza de la capacidad del cliente, ni cuándo se sondeó el servidor. El CBOM no trae ningún dato de sesión en `metadata`.

Esto choca con el principio de honestidad del proyecto: una estimación nunca debe presentarse como negociación observada.

Además, la revisión de robustez encontró dos riesgos al compartir exportaciones:

- **Inyección de fórmulas en el CSV.** Los nombres de host pueden venir de los SAN del certificado, que elige el servidor remoto. Un SAN como `=HYPERLINK(...)` acaba en una celda que una hoja de cálculo ejecuta.
- **Datos personales en el CBOM.** El CBOM incluye el nombre del equipo (`os.Hostname()`) y rutas de ejecutables con el nombre de usuario. Eso impide compartirlo fuera de la organización sin editarlo a mano.

## What Changes

- **Procedencia de la sesión.** El snapshot añade un bloque `provenance` con:
  - **Historial de captura:** si la captura pasiva estuvo activa en algún momento, sus periodos (inicio, fin) y las interfaces usadas en cada uno.
  - **Evidencia:** recuento de conexiones `observada` y `estimada`.
  - **Resultados de sondeo por destino:** sondeados, clasificados por puerto, no auditados, con error o desconocidos, y pendientes; más el sondeo más antiguo.

  `capture` mantiene su significado actual (estado en vivo). Es un cambio aditivo en el JSON.
- **Markdown:**
  - Una línea destacada de procedencia justo debajo de la fecha. Por ejemplo: «captura activa 12 min en en0: 18 de 57 conexiones observadas; el resto estimadas».
  - Una tabla de destinos con app, destino, transporte, protocolo, grupo o KEX, evidencia y veredicto.
- **CSV:** columnas nuevas al final, para no romper la posición de las existentes: `fuente_cliente`, `confianza_cliente`, `sondeado_en` y `observado_en`.
- **CBOM:** propiedades `pqc-monitor:*` en `metadata` con la procedencia de la sesión.
- **Protección del CSV contra inyección de fórmulas.** Toda celda que empiece por `=`, `+`, `-`, `@`, tabulador o retorno de carro se prefija con `'`. En Markdown también se neutralizan los caracteres que permiten inyectar enlaces o HTML desde datos remotos.
- **Nombres desde certificados validados.** Un SAN solo se usa como nombre de host si es un nombre DNS válido.
- **CBOM anónimo opcional:**
  - El nombre del equipo se sustituye por un identificador neutro.
  - El directorio personal de las rutas se sustituye por `~`.
  - El documento declara que está anonimizado.
  - Disponible con `--cbom --anonymize` en el CLI, `format=cbom&anonymize=1` en `--web` y una opción «CBOM anónimo» en la GUI.

**Fuera de alcance:**

- Anonimizar JSON, CSV y Markdown. Se puede añadir después con el mismo mecanismo.
- Mostrar la procedencia en la GUI más allá de lo que ya enseñan las tarjetas y la columna de evidencia.
- Persistir el historial entre sesiones. Sigue siendo todo en memoria.

## Capabilities

### New Capabilities
- `export-provenance`: qué procedencia de la sesión registra el sistema (historial de captura, recuentos de evidencia y resultados de sondeo) y cómo la declara cada formato de exportación.

### Modified Capabilities
- `monitor-ui`: la exportación CSV neutraliza fórmulas y añade columnas de procedencia; el Markdown neutraliza enlaces y HTML de datos remotos e incluye la tabla de destinos; la GUI ofrece «CBOM anónimo». Se añaden como requisitos nuevos para no chocar con el requisito «Exportación» que modifica el cambio abierto `add-quic-passive-capture-cbom`.
- `cli`: `--anonymize` junto a `--cbom`.
- `connection-discovery`: validación de los nombres de host tomados de los SAN del certificado.
- `cbom-export`: anonimización opcional (las propiedades de procedencia en `metadata` las define `export-provenance`). Esta capability la introduce `add-quic-passive-capture-cbom`, que debe archivarse antes que este cambio.

## Impact

- **Código:**
  - `internal/model`: tipos de procedencia y del historial de captura.
  - `internal/store`: registrar los periodos de captura en `SetCaptureStatus` y calcular la procedencia en `Snapshot`.
  - `internal/server/export.go` y `cbom.go`: los formatos, el saneado y la anonimización.
  - `internal/server/server.go`: el parámetro `anonymize`.
  - `cmd/pqc-monitor`: el flag `--anonymize` y el formato `cbom-anon` en `SaveExport`.
  - `internal/names`: validación de los SAN.
  - `web/static`: la opción de exportación.
- **Formatos:**
  - JSON: aditivo (`provenance`).
  - CSV: cuatro columnas nuevas al final. Las celdas que empezaban por `=+-@` ahora llevan `'` delante.
  - Markdown: secciones nuevas.
  - CBOM: propiedades nuevas en `metadata`, sigue validando contra CycloneDX 1.6.
  - Hay que regenerar los golden de `internal/server/testdata`.
- **Dependencias:** ninguna nueva.
- **Orden:** archivar `add-quic-passive-capture-cbom` antes de archivar este cambio.
