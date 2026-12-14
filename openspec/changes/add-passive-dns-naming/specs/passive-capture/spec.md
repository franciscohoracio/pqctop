# Spec Delta

## MODIFIED Requirements

### Requirement: Solo metadatos de handshake
El sistema SHALL extraer únicamente estos metadatos:
- en TLS, del ClientHello y el ServerHello: versión, grupos ofrecidos y `key_share`, grupo elegido y SNI;
- en SSH: listas de KEX de ambos `KEXINIT` y banner;
- en QUIC: los mismos campos TLS, del ClientHello y el ServerHello contenidos en los paquetes Initial;
- en DNS sin cifrar (puerto 53): identificador, nombre y tipo de la pregunta, y los registros CNAME, A y AAAA de la sección de respuesta.

MUST NOT inspeccionar ni descifrar ningún otro dato.

#### Scenario: Datos de aplicación cifrados
- **WHEN** una conexión TLS ya completó el handshake y transmite datos de aplicación
- **THEN** esos registros se descartan sin analizarlos

#### Scenario: Paquetes QUIC posteriores al Initial
- **WHEN** se capturan paquetes QUIC Handshake o 1-RTT
- **THEN** se descartan sin intentar descifrarlos

#### Scenario: Secciones DNS adicionales
- **WHEN** una respuesta DNS incluye registros en las secciones de autoridad o adicional, o registros de tipos distintos de CNAME, A y AAAA
- **THEN** esos registros se ignoran sin extraer ningún dato de ellos

## ADDED Requirements

### Requirement: Nombres de host desde respuestas DNS observadas
Con la captura activa, el sistema SHALL asociar a cada dirección A o AAAA de una respuesta DNS sin cifrar el nombre de la pregunta, siguiendo la cadena de CNAME desde ese nombre. Las direcciones que no pertenezcan a esa cadena MUST ignorarse.

#### Scenario: Respuesta con CNAME
- **WHEN** se observa la respuesta a `www.google.com` con CNAME `forcesafesearch.google.com` y A `216.239.38.120`
- **THEN** la IP `216.239.38.120` queda asociada al nombre `www.google.com`

#### Scenario: Dirección fuera de la cadena
- **WHEN** la respuesta a `a.example.org` incluye además un registro A para `b.example.net` que no pertenece a la cadena de CNAME
- **THEN** la dirección de `b.example.net` no se asocia a ningún nombre

#### Scenario: DNS cifrado
- **WHEN** una aplicación resuelve nombres con DNS sobre HTTPS o sobre TLS
- **THEN** no se obtiene ningún nombre de esas resoluciones y la conexión usa las demás fuentes de nombre

### Requirement: Correlación de respuestas DNS con consultas
El sistema SHALL aceptar una respuesta DNS solo si corresponde a una consulta saliente observada en los 5 s anteriores con el mismo identificador, el mismo servidor, los mismos puertos y el mismo nombre de pregunta. Las respuestas con código de error y las que no coincidan MUST descartarse. El sistema MUST limitar a 1024 las consultas pendientes.

#### Scenario: Respuesta no solicitada
- **WHEN** llega una respuesta DNS cuyo identificador no corresponde a ninguna consulta saliente observada
- **THEN** la respuesta se descarta y no se asocia ningún nombre

#### Scenario: Respuesta tardía
- **WHEN** la respuesta a una consulta llega 6 s después de la consulta
- **THEN** la respuesta se descarta

#### Scenario: Respuesta NXDOMAIN
- **WHEN** la respuesta a una consulta tiene código NXDOMAIN
- **THEN** no se asocia ningún nombre

### Requirement: Retención en memoria de nombres DNS observados
El sistema SHALL conservar las asociaciones IP → nombre obtenidas de DNS solo en memoria, como máximo 30 min desde la última respuesta que las confirmó y con un límite de 4096 IPs, descartando primero las más antiguas. Al detener la captura MUST borrarlas. Los nombres que no correspondan a ninguna conexión del inventario MUST NOT aparecer en el snapshot ni en las exportaciones.

#### Scenario: Captura detenida
- **WHEN** el usuario detiene la captura
- **THEN** se borran todas las asociaciones IP → nombre obtenidas de DNS

#### Scenario: Nombre resuelto sin conexión
- **WHEN** se observa la resolución de `tracker.example.org` y ninguna aplicación abre una conexión a sus direcciones
- **THEN** ese nombre no aparece en el snapshot ni en ninguna exportación

#### Scenario: Límite de entradas
- **WHEN** hay 4096 IPs asociadas y se observa una respuesta con una IP nueva
- **THEN** se descarta la asociación confirmada hace más tiempo y se guarda la nueva

### Requirement: DNS malformado
El sistema SHALL descartar sin error visible los paquetes DNS truncados, con punteros de compresión que formen bucles o apunten fuera del mensaje, con nombres de más de 255 octetos o con más de 64 registros de respuesta. En TCP MUST analizar solo los mensajes completos contenidos en un único segmento.

#### Scenario: Bucle de compresión
- **WHEN** una respuesta DNS contiene un puntero de compresión que apunta a sí mismo
- **THEN** el paquete se descarta y la captura continúa

#### Scenario: Respuesta TCP en varios segmentos
- **WHEN** una respuesta DNS por TCP ocupa dos segmentos
- **THEN** se descarta sin asociar ningún nombre
