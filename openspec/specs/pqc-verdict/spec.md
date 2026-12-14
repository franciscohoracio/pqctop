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
El sistema SHALL calcular para cada conexión un veredicto: `protegida`, `posible-downgrade`, `actualiza-app`, `servidor-listo`, `sin-pqc-proveedor`, `legacy`, `sin-cifrar` o `indeterminado`. Con evidencia `estimada`, el veredicto MUST derivarse del estado del servidor y de la capacidad del cliente según los escenarios siguientes. Con evidencia `observada`, se aplica el requisito "Veredicto con negociación observada".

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
El sistema SHALL asociar a cada veredicto un mensaje con la acción a tomar. Cuando se conozca la versión mínima con PQC de la app, el mensaje de `actualiza-app` MUST incluirla. El mensaje de `posible-downgrade` MUST mencionar como causas probables un proxy de inspección TLS, un balanceador con configuraciones heterogéneas o un ataque de downgrade.

#### Scenario: Recomendación de actualización
- **WHEN** Chrome 120 tiene veredicto `actualiza-app` y la versión mínima conocida es 131
- **THEN** el mensaje indica actualizar Google Chrome a la versión 131 o superior

#### Scenario: Recomendación hacia el proveedor
- **WHEN** el veredicto es `sin-pqc-proveedor`
- **THEN** el mensaje indica que el servidor aún no soporta PQC y que la acción depende del proveedor

#### Scenario: Recomendación ante posible downgrade
- **WHEN** el veredicto es `posible-downgrade`
- **THEN** el mensaje indica que se negoció un grupo clásico pese a que ambos lados soportan PQC y pide revisar proxies de inspección TLS, balanceadores y la red

### Requirement: Veredicto agregado por aplicación
El sistema SHALL calcular para cada app su peor veredicto según este orden de severidad: `sin-cifrar`, `posible-downgrade`, `legacy`, `actualiza-app`, `sin-pqc-proveedor`, `servidor-listo`, `protegida`, `indeterminado`. También MUST calcular el conteo de destinos por veredicto.

#### Scenario: App con destinos mixtos
- **WHEN** una app tiene tres destinos `protegida` y uno `legacy`
- **THEN** el peor veredicto de la app es `legacy` y los conteos son 3 `protegida` y 1 `legacy`

#### Scenario: Downgrade frente a legacy
- **WHEN** una app tiene un destino `legacy` y otro `posible-downgrade`
- **THEN** el peor veredicto de la app es `posible-downgrade`

### Requirement: Lenguaje honesto
El sistema MUST NOT describir como negociación observada un veredicto con evidencia `estimada`. El veredicto `protegida` SHALL presentarse como "confirmada" solo con evidencia `observada` y como "probable" en cualquier otro caso. Solo `protegida` MUST contarse como protegida frente a *harvest now, decrypt later*, y el resumen MUST indicar cuántas de esas conexiones están confirmadas.

#### Scenario: Etiqueta del veredicto protegido
- **WHEN** una conexión tiene veredicto `protegida` con evidencia `estimada`
- **THEN** su etiqueta visible indica que la protección es probable, no confirmada

#### Scenario: Etiqueta del veredicto protegido observado
- **WHEN** una conexión tiene veredicto `protegida` con evidencia `observada`
- **THEN** su etiqueta visible indica que la protección está confirmada por la negociación observada

#### Scenario: Métrica de protección
- **WHEN** se calcula el porcentaje de conexiones protegidas
- **THEN** solo cuentan las conexiones con veredicto `protegida` y el resumen desglosa cuántas están confirmadas

### Requirement: Evidencia del veredicto
El sistema SHALL marcar cada veredicto con su evidencia. La evidencia es `observada` cuando la conexión tiene una observación con el grupo o KEX elegido. En cualquier otro caso es `estimada`.

#### Scenario: Conexión con handshake capturado
- **WHEN** la captura pasiva registró el ServerHello de una conexión
- **THEN** su veredicto tiene evidencia `observada`

#### Scenario: Conexión anterior a la captura
- **WHEN** una conexión ya estaba abierta antes de activar la captura y no se observó su handshake
- **THEN** su veredicto tiene evidencia `estimada` y se calcula con el estado del servidor y la capacidad del cliente

### Requirement: Veredicto con negociación observada
Con evidencia `observada`, el sistema SHALL aplicar la primera regla que se cumpla:
1. TLS ≤ 1.2 o KEX SSH legacy → `legacy`.
2. Grupo o KEX elegido post-cuántico → `protegida`.
3. Se cumple "Detección de posible downgrade" → `posible-downgrade`.
4. El cliente ofreció PQC → `sin-pqc-proveedor`.
5. Servidor `clasico` → `sin-pqc-proveedor`.
6. Resto → `actualiza-app`.

#### Scenario: Grupo híbrido negociado
- **WHEN** se observó X25519MLKEM768 como grupo elegido
- **THEN** el veredicto es `protegida` con evidencia `observada`, aunque el sondeo activo haya fallado

#### Scenario: Cliente que no ofrece PQC
- **WHEN** el cliente no ofreció ningún grupo post-cuántico y el sondeo indica que el servidor es `pqc`
- **THEN** el veredicto es `actualiza-app` con evidencia `observada`

#### Scenario: Servidor que ignora la oferta PQC
- **WHEN** el cliente ofreció X25519MLKEM768, el servidor eligió X25519 y el sondeo activo no indica `pqc`
- **THEN** el veredicto es `sin-pqc-proveedor` con evidencia `observada`

### Requirement: Detección de posible downgrade
El sistema SHALL asignar el veredicto `posible-downgrade` cuando el cliente ofreció PQC en un handshake observado y se negoció un algoritmo clásico, pero un sondeo activo vigente al mismo destino, transporte y SNI encontró el servidor en estado `pqc`. En SSH, también MUST asignarlo cuando el `KEXINIT` observado del servidor no anuncie KEX post-cuántico y el sondeo sí.

#### Scenario: Grupo clásico pese a soporte confirmado
- **WHEN** el cliente ofreció X25519MLKEM768, se negoció X25519 y el sondeo activo de ese destino eligió X25519MLKEM768
- **THEN** el veredicto es `posible-downgrade`

#### Scenario: KEXINIT SSH alterado
- **WHEN** el `KEXINIT` observado del servidor SSH no incluye `mlkem768x25519-sha256` y el sondeo del mismo servidor sí lo incluye
- **THEN** el veredicto es `posible-downgrade`
