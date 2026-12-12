# pqc-verdict Specification

## Purpose

Traducir los resultados técnicos de servidor y cliente en un veredicto único por conexión y por aplicación, con una acción recomendada y sin presentar una estimación como si fuera una observación.

## Requirements

### Requirement: Estado del servidor
El sistema SHALL clasificar cada destino en uno de estos estados de servidor: `pqc`, `clasico`, `legacy`, `texto-claro`, `desconocido`, `no-auditado` o `excluido`. La clasificación MUST basarse en el resultado del sondeo o en la regla de puerto.

#### Scenario: Grupo TLS post-cuántico
- **WHEN** el grupo TLS negociado es 0x11ec, 0x11eb, 0x11ed, 0x0200, 0x0201, 0x0202 o 0x6399
- **THEN** el estado del servidor es `pqc`

#### Scenario: KEX SSH post-cuántico
- **WHEN** el servidor SSH anuncia `mlkem768x25519-sha256`, `sntrup761x25519-sha512` o `sntrup761x25519-sha512@openssh.com`
- **THEN** el estado del servidor es `pqc`

#### Scenario: Intercambio clásico moderno
- **WHEN** el servidor negocia TLS 1.3 con un grupo clásico, o es un servidor SSH sin KEX post-cuántico pero con algún KEX que no es legacy
- **THEN** el estado del servidor es `clasico`

#### Scenario: Protocolo obsoleto
- **WHEN** el servidor solo acepta TLS 1.2 o inferior, o en SSH solo anuncia `diffie-hellman-group1-sha1` o `diffie-hellman-group14-sha1`
- **THEN** el estado del servidor es `legacy`

#### Scenario: Sondeo fallido
- **WHEN** el sondeo termina en error o el servidor rechaza la conexión sin SNI
- **THEN** el estado del servidor es `desconocido` y se registra el motivo

### Requirement: Veredicto combinado
El sistema SHALL calcular para cada conexión un veredicto a partir del estado del servidor y de la capacidad del cliente: `protegida`, `actualiza-app`, `servidor-listo`, `sin-pqc-proveedor`, `legacy`, `sin-cifrar` o `indeterminado`.

#### Scenario: Ambos lados con PQC
- **WHEN** el servidor es `pqc` y el cliente `soporta`
- **THEN** el veredicto es `protegida`

#### Scenario: Cliente sin PQC frente a servidor con PQC
- **WHEN** el servidor es `pqc` y el cliente `no soporta`
- **THEN** el veredicto es `actualiza-app`

#### Scenario: Cliente desconocido frente a servidor con PQC
- **WHEN** el servidor es `pqc` y el cliente es `desconocido`
- **THEN** el veredicto es `servidor-listo`

#### Scenario: Servidor clásico
- **WHEN** el servidor es `clasico`, sin importar la capacidad del cliente
- **THEN** el veredicto es `sin-pqc-proveedor`

#### Scenario: Servidor legacy
- **WHEN** el servidor es `legacy`
- **THEN** el veredicto es `legacy`

#### Scenario: Texto claro
- **WHEN** el servidor es `texto-claro`
- **THEN** el veredicto es `sin-cifrar`

#### Scenario: Sin datos del servidor
- **WHEN** el servidor es `desconocido`, `no-auditado` o `excluido`
- **THEN** el veredicto es `indeterminado` y conserva el motivo

### Requirement: Acción recomendada
El sistema SHALL asociar a cada veredicto un mensaje con la acción a tomar. Cuando se conozca la versión mínima con PQC de la app, el mensaje de `actualiza-app` MUST incluirla.

#### Scenario: Recomendación de actualización
- **WHEN** Chrome 120 tiene veredicto `actualiza-app` y la versión mínima conocida es 131
- **THEN** el mensaje indica actualizar Google Chrome a la versión 131 o superior

#### Scenario: Recomendación hacia el proveedor
- **WHEN** el veredicto es `sin-pqc-proveedor`
- **THEN** el mensaje indica que el servidor aún no soporta PQC y que la acción depende del proveedor

### Requirement: Veredicto agregado por aplicación
El sistema SHALL calcular para cada app su peor veredicto según este orden de severidad: `sin-cifrar`, `legacy`, `actualiza-app`, `sin-pqc-proveedor`, `servidor-listo`, `protegida`, `indeterminado`. También MUST calcular el conteo de destinos por veredicto.

#### Scenario: App con destinos mixtos
- **WHEN** una app tiene tres destinos `protegida` y uno `legacy`
- **THEN** el peor veredicto de la app es `legacy` y los conteos son 3 `protegida` y 1 `legacy`

### Requirement: Lenguaje honesto
El sistema MUST NOT describir un veredicto como negociación observada. El veredicto `protegida` SHALL presentarse siempre como probable, y solo `protegida` MUST contarse como protegida frente a *harvest now, decrypt later*.

#### Scenario: Etiqueta del veredicto protegido
- **WHEN** una conexión tiene veredicto `protegida`
- **THEN** su etiqueta visible indica que la protección es probable, no confirmada

#### Scenario: Métrica de protección
- **WHEN** se calcula el porcentaje de conexiones protegidas
- **THEN** solo cuentan las conexiones con veredicto `protegida`
