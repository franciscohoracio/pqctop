# server-probing Specification

## Purpose

Determinar, mediante sondeos activos y no intrusivos, qué intercambio de claves y qué certificado ofrece el servidor de cada destino TLS o SSH, y detectar los protocolos en texto claro.

## Requirements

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

### Requirement: Detección de texto claro por puerto
El sistema SHALL clasificar como "texto claro", sin sondearlos, los destinos en los puertos 80, 21, 23, 110 y 143.

#### Scenario: Conexión HTTP sin cifrar
- **WHEN** una app tiene una conexión hacia el puerto 80
- **THEN** el destino se clasifica como texto claro sin abrir ninguna conexión de sondeo

### Requirement: Sondeo TLS
El sistema SHALL abrir una conexión TLS hacia el destino ofreciendo los grupos híbridos post-cuánticos y los clásicos. Debe enviar el SNI cuando se conozca el nombre de host y registrar la versión de TLS, la suite, el grupo de intercambio negociado y los datos del certificado hoja.

#### Scenario: Servidor con PQC híbrida
- **WHEN** se sondea un servidor que acepta `X25519MLKEM768`
- **THEN** el resultado registra TLS 1.3 y el grupo `X25519MLKEM768` (0x11ec)

#### Scenario: Servidor solo clásico
- **WHEN** se sondea un servidor TLS 1.3 que solo acepta `X25519`
- **THEN** el resultado registra TLS 1.3 y el grupo `X25519`

#### Scenario: Servidor TLS 1.2
- **WHEN** se sondea un servidor cuya versión máxima es TLS 1.2
- **THEN** el resultado registra TLS 1.2 y la suite negociada

#### Scenario: SNI conocido
- **WHEN** el destino tiene un nombre de host asociado
- **THEN** el sondeo envía ese nombre como SNI

### Requirement: Datos del certificado
El sistema SHALL registrar del certificado hoja el algoritmo de clave y su tamaño, el algoritmo de firma, el emisor, la fecha de vencimiento y si es válido frente a los certificados raíz del sistema. Un certificado inválido MUST registrarse sin abortar el sondeo.

#### Scenario: Certificado no confiable
- **WHEN** el servidor presenta un certificado autofirmado
- **THEN** el sondeo completa, registra el grupo negociado y marca el certificado como no válido

### Requirement: Sondeo SSH sin autenticación
El sistema SHALL conectarse al servidor SSH, leer su banner, enviar un banner propio y leer el mensaje `KEXINIT` para registrar el software del servidor, los algoritmos KEX y los de clave de host que anuncia. Después MUST cerrar la conexión sin intentar autenticarse.

#### Scenario: OpenSSH moderno
- **WHEN** se sondea un servidor OpenSSH 10
- **THEN** el resultado incluye el banner del servidor y la lista KEX, que contiene `mlkem768x25519-sha256`

#### Scenario: Respuesta malformada
- **WHEN** el servidor envía un paquete `KEXINIT` truncado o con una longitud mayor a 35000 bytes
- **THEN** el sondeo termina con estado de error, sin bloquearse ni consumir memoria sin límite

### Requirement: Límites de sondeo
El sistema SHALL limitar los sondeos a 8 simultáneos como máximo y aplicar a cada uno un timeout de 3 s. Un sondeo que exceda el timeout MUST quedar como error.

#### Scenario: Servidor que no responde
- **WHEN** un destino no responde en 3 s
- **THEN** el sondeo termina con estado "error: timeout" y libera su lugar de concurrencia

### Requirement: Caché de resultados
El sistema SHALL guardar en memoria el resultado de cada sondeo por `host:puerto` y transporte (`tcp` o `quic`), durante 30 min si fue exitoso y durante 5 min si fue un error, y MUST NOT volver a sondear un destino mientras su resultado siga vigente.

#### Scenario: Destino ya sondeado
- **WHEN** una segunda app se conecta a un destino sondeado hace 10 min
- **THEN** se reutiliza el resultado en caché sin abrir una nueva conexión

#### Scenario: Mismo destino por TCP y QUIC
- **WHEN** `example.com:443` ya tiene un resultado TLS sobre TCP en caché y aparece una conexión QUIC al mismo destino
- **THEN** se ejecuta un sondeo QUIC independiente y ambos resultados se guardan por separado

### Requirement: Exclusiones de sondeo
El sistema SHALL permitir que el usuario excluya del sondeo hosts o rangos CIDR, desactive el sondeo de redes privadas (RFC1918) y desactive por completo el sondeo SSH. Los destinos excluidos MUST mostrarse como "excluido".

#### Scenario: Red privada excluida
- **WHEN** el usuario inicia la herramienta con redes privadas excluidas y una app se conecta a 192.168.1.50:22
- **THEN** no se envía sondeo y el destino aparece como "excluido"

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
