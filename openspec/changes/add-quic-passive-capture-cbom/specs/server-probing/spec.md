# Spec Delta

## ADDED Requirements

### Requirement: Sondeo QUIC
Para cada destino con transporte `quic`, el sistema SHALL enviar un paquete QUIC v1 Initial de al menos 1200 bytes. El paquete contiene un ClientHello TLS 1.3 con ALPN `h3`, con SNI cuando se conozca el nombre y con los grupos híbridos post-cuánticos primero. El sistema MUST descifrar el Initial de respuesta con las claves de RFC 9001, clasificar el servidor según el grupo del ServerHello y cerrar sin completar el handshake.

#### Scenario: Servidor QUIC con PQC híbrida
- **WHEN** el servidor QUIC responde con un ServerHello que elige X25519MLKEM768
- **THEN** el resultado registra transporte `quic`, TLS 1.3 y el grupo X25519MLKEM768, y el estado del servidor es `pqc`

#### Scenario: Servidor QUIC solo clásico
- **WHEN** el ServerHello QUIC elige X25519
- **THEN** el estado del servidor es `clasico`

#### Scenario: Servidor que pide Retry
- **WHEN** el servidor responde con un paquete Retry válido
- **THEN** el sistema reenvía el Initial con el token recibido una sola vez y analiza la respuesta

#### Scenario: Versión QUIC no soportada
- **WHEN** el servidor responde con Version Negotiation sin incluir QUIC v1
- **THEN** el estado del servidor es `desconocido` con el motivo "versión QUIC no soportada"

#### Scenario: Sin respuesta UDP
- **WHEN** no llega respuesta en el timeout tras dos reintentos del Initial
- **THEN** el estado del servidor es `desconocido` con el motivo "error: timeout"

## MODIFIED Requirements

### Requirement: Selección de destinos a sondear por puerto
El sistema SHALL sondear como TLS los destinos TCP en los puertos 443, 8443, 993, 995, 465, 636, 853 y 5223, como SSH los del puerto TCP 22 y como QUIC los destinos con transporte `quic` en los puertos QUIC configurados (por defecto 443). Las tres listas MUST poder configurarse. Los destinos en otros puertos MUST marcarse como "no auditado" y no sondearse.

#### Scenario: Puerto TLS conocido
- **WHEN** se descubre una conexión TCP hacia el puerto 443
- **THEN** se programa un sondeo TLS hacia ese destino

#### Scenario: Destino QUIC
- **WHEN** se descubre una conexión con transporte `quic` hacia el puerto 443
- **THEN** se programa un sondeo QUIC hacia ese destino y no un sondeo TLS sobre TCP

#### Scenario: Puerto desconocido
- **WHEN** se descubre una conexión hacia el puerto 9000
- **THEN** el destino queda como "no auditado" y no se le envía ningún sondeo

### Requirement: Caché de resultados
El sistema SHALL guardar en memoria el resultado de cada sondeo por `host:puerto` y transporte (`tcp` o `quic`), durante 30 min si fue exitoso y durante 5 min si fue un error, y MUST NOT volver a sondear un destino mientras su resultado siga vigente.

#### Scenario: Destino ya sondeado
- **WHEN** una segunda app se conecta a un destino sondeado hace 10 min
- **THEN** se reutiliza el resultado en caché sin abrir una nueva conexión

#### Scenario: Mismo destino por TCP y QUIC
- **WHEN** `example.com:443` ya tiene un resultado TLS sobre TCP en caché y aparece una conexión QUIC al mismo destino
- **THEN** se ejecuta un sondeo QUIC independiente y ambos resultados se guardan por separado

### Requirement: Prueba manual de host
El sistema SHALL permitir que el usuario sondee bajo demanda cualquier `host[:puerto]`. El protocolo se elige por el puerto (443 por defecto), salvo que el usuario pida QUIC explícitamente, en cuyo caso se ejecuta un sondeo QUIC. Este sondeo MUST ignorar la caché.

#### Scenario: Prueba de un dominio
- **WHEN** el usuario solicita probar `example.com`
- **THEN** se ejecuta un sondeo TLS a `example.com:443` con SNI `example.com` y se devuelve el resultado completo

#### Scenario: Prueba QUIC de un dominio
- **WHEN** el usuario solicita probar `example.com` con QUIC
- **THEN** se ejecuta un sondeo QUIC a `example.com:443` con SNI `example.com` y se devuelve el grupo elegido por el servidor

#### Scenario: Host inválido
- **WHEN** el usuario solicita probar un host que no resuelve
- **THEN** se devuelve un error que explica que no se pudo resolver el nombre
