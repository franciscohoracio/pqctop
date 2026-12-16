# export-provenance Specification

## Purpose

Que cada exportación declare de dónde salen sus datos: si hubo captura pasiva en la sesión, cuántas conexiones se observaron y cuántas se estimaron, y qué resultado dieron los sondeos. Así quien recibe un reporte no confunde una estimación con una negociación observada.

## Requirements

### Requirement: Historial de captura de la sesión
El sistema SHALL registrar en memoria cada periodo de la sesión en que la captura pasiva estuvo `activa`, con su inicio, su fin (vacío si sigue activa) y las interfaces usadas. El historial MUST conservarse aunque la captura se desactive después, y MUST guardar como mínimo los 50 periodos más recientes.

#### Scenario: Captura activada y desactivada antes de exportar
- **WHEN** el usuario activa la captura a las 10:00, la desactiva a las 10:12 y exporta a las 10:15
- **THEN** la procedencia indica que la captura estuvo activa un periodo de 10:00 a 10:12, aunque el estado actual de la captura sea `desactivada`

#### Scenario: Captura nunca activada
- **WHEN** el usuario exporta una sesión en la que nunca activó la captura
- **THEN** la procedencia indica que la captura no estuvo activa en ningún momento y no lista periodos

#### Scenario: Captura no disponible
- **WHEN** el usuario intenta activar la captura y el sistema operativo no concede permiso
- **THEN** no se registra ningún periodo y la procedencia conserva el motivo del último intento fallido

### Requirement: Recuento de evidencia
La procedencia SHALL incluir el número de conexiones con evidencia `observada` y con evidencia `estimada`. La suma de ambos MUST ser igual al total de conexiones del snapshot.

#### Scenario: Sesión mixta
- **WHEN** el snapshot tiene 57 conexiones, de las que 18 tienen evidencia `observada`
- **THEN** la procedencia indica 18 observadas y 39 estimadas

### Requirement: Resultado de los sondeos por destino
La procedencia SHALL contar los destinos distintos (IP, puerto y transporte) según el resultado de su sondeo: `sondeado` (servidor `pqc`, `clasico` o `legacy`), `por-puerto` (`texto-claro` o `excluido`), `no-auditado`, `error` (con error o `desconocido`) y `pendiente` (sin resultado aún). También SHALL incluir la fecha del sondeo más antiguo usado.

#### Scenario: Destinos con distintos resultados
- **WHEN** la sesión tiene 40 destinos sondeados con éxito, 3 con error de conexión, 2 no auditados y 1 pendiente
- **THEN** la procedencia indica 40 `sondeado`, 3 `error`, 2 `no-auditado` y 1 `pendiente`

#### Scenario: Mismo destino en varias conexiones
- **WHEN** tres apps se conectan al mismo `IP:443` por TCP
- **THEN** ese destino cuenta una sola vez

### Requirement: Procedencia en la exportación JSON
La exportación JSON y la salida de `--json` SHALL incluir un objeto `provenance` con el historial de captura, el recuento de evidencia y los resultados de sondeo. El campo `capture` MUST mantener su significado actual: el estado de la captura en el momento de exportar.

#### Scenario: Estado actual y procedencia distintos
- **WHEN** se exporta en JSON después de desactivar una captura que estuvo activa
- **THEN** `capture.state` vale `desactivada` y `provenance` lista el periodo en que estuvo activa

### Requirement: Línea de procedencia en el reporte Markdown
El reporte Markdown SHALL mostrar, inmediatamente después de la fecha de generación y antes del resumen, una línea destacada que diga si la captura estuvo activa (con duración total e interfaces), cuántas conexiones se observaron y cuántas se estimaron, y cuántos destinos se sondearon, dieron error o no se auditaron.

#### Scenario: Sesión con captura
- **WHEN** la captura estuvo activa 12 minutos en `en0` y se observaron 18 de 57 conexiones
- **THEN** la línea indica captura activa durante 12 min en `en0`, 18 de 57 conexiones observadas y 39 estimadas por sondeo del servidor y estimación del cliente

#### Scenario: Sesión sin captura
- **WHEN** la captura no se activó en la sesión
- **THEN** la línea indica que la captura no se activó y que todos los veredictos son estimados

### Requirement: Tabla de destinos en el reporte Markdown
El reporte Markdown SHALL incluir una sección de destinos con una fila por conexión y las columnas aplicación, destino, transporte, protocolo, grupo o KEX, evidencia y veredicto, ordenada por el riesgo de la aplicación y después por destino.

#### Scenario: Destino observado
- **WHEN** una conexión de Chrome a `cloudflare.com:443` tiene evidencia `observada` y grupo X25519MLKEM768
- **THEN** la tabla de destinos tiene una fila de Chrome a `cloudflare.com:443` con grupo X25519MLKEM768 y evidencia `observada`

### Requirement: Columnas de procedencia en el CSV
La exportación CSV SHALL añadir, después de las columnas existentes y en este orden, `fuente_cliente`, `confianza_cliente`, `sondeado_en` y `observado_en`, con las fechas en RFC 3339 UTC y vacías cuando no apliquen. Las columnas existentes MUST mantener su nombre y su posición.

#### Scenario: Conexión estimada
- **WHEN** una conexión tiene un sondeo de las 10:05 UTC, capacidad de cliente tomada de la base de conocimiento con confianza alta y ninguna observación
- **THEN** su fila tiene la fuente de la base de conocimiento en `fuente_cliente`, `alta` en `confianza_cliente`, la fecha de las 10:05 UTC en `sondeado_en` y `observado_en` vacío

#### Scenario: Compatibilidad posicional
- **WHEN** un script lee la columna 11 del CSV
- **THEN** sigue obteniendo `evidencia`

### Requirement: Procedencia en el CBOM
El CBOM SHALL incluir en `metadata.properties` la procedencia de la sesión con nombres `pqc-monitor:*`: si la captura estuvo activa, los segundos totales de captura, las conexiones observadas y estimadas, y los destinos por resultado de sondeo. El documento MUST seguir validando contra el esquema CycloneDX 1.6.

#### Scenario: CBOM de una sesión sin captura
- **WHEN** se exporta el CBOM de una sesión sin captura con 10 conexiones
- **THEN** `metadata.properties` indica que la captura no estuvo activa, 0 observadas y 10 estimadas, y el documento valida contra CycloneDX 1.6
