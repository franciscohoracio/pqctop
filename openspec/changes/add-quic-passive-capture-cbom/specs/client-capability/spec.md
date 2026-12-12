# Spec Delta

## ADDED Requirements

### Requirement: Capacidad observada del cliente
Cuando la captura pasiva observe ClientHellos o `KEXINIT` de una app para un protocolo, el sistema SHALL derivar su capacidad de esas observaciones con confianza `observada`, con prioridad sobre cualquier estimación. Si algún handshake observado ofreció un grupo o KEX post-cuántico, la capacidad es `soporta`. Si ninguno lo ofreció, es `no soporta`. La fuente MUST indicar cuántos handshakes se observaron.

#### Scenario: App desconocida que ofrece ML-KEM
- **WHEN** una app sin entrada en la base de conocimiento envía un ClientHello con `key_share` X25519MLKEM768
- **THEN** su capacidad TLS es `soporta` con confianza `observada` y la fuente indica el número de handshakes observados

#### Scenario: Observación que contradice la base de conocimiento
- **WHEN** la base de conocimiento estima `soporta` para una app y todos sus ClientHellos observados ofrecen solo grupos clásicos
- **THEN** su capacidad es `no soporta` con confianza `observada`

#### Scenario: Ofertas mixtas
- **WHEN** una app envía un ClientHello con X25519MLKEM768 y otro solo con X25519
- **THEN** su capacidad es `soporta` con confianza `observada`, y cada conexión conserva su propia observación

## MODIFIED Requirements

### Requirement: Resultado de capacidad del cliente
El sistema SHALL asignar a cada aplicación una capacidad PQC por protocolo: `soporta`, `no soporta` o `desconocido`. Junto con ella MUST registrar la fuente de la estimación o la observación, la confianza (`observada`, `alta` o `media`) y, si se conoce, la versión detectada. El protocolo QUIC MUST tratarse como TLS para la estimación.

#### Scenario: Sin información
- **WHEN** la app no es un binario Go, no aparece en la base de conocimiento, no se puede leer su versión y no hay handshakes observados
- **THEN** su capacidad es `desconocido`, con la fuente "sin datos"

#### Scenario: Conexión QUIC de una app conocida
- **WHEN** Chrome 156 tiene una conexión con transporte `quic`
- **THEN** su capacidad para esa conexión se estima con la entrada TLS de la base de conocimiento
