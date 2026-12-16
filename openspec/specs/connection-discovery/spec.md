# connection-discovery Specification

## Purpose

Descubrir las conexiones de red salientes del equipo, atribuirlas a la aplicación que las abrió y darles un nombre de host confiable, sin requerir permisos de administrador.

## Requirements

### Requirement: Enumeración periódica de conexiones TCP
El sistema SHALL leer las conexiones TCP activas del sistema operativo a un intervalo configurable (por defecto 2 s) en Windows, macOS y Linux, sin requerir permisos de administrador ni drivers.

#### Scenario: Lectura sin privilegios
- **WHEN** el usuario ejecuta la herramienta como usuario normal en cualquiera de los tres sistemas operativos
- **THEN** el sistema obtiene la lista de conexiones TCP establecidas sin pedir elevación de privilegios

#### Scenario: Intervalo configurable
- **WHEN** el usuario inicia la herramienta con un intervalo de 5 s
- **THEN** el sistema lee las conexiones cada 5 s

### Requirement: Atribución de conexión a proceso
El sistema SHALL asociar cada conexión con el PID del proceso dueño y, cuando sea accesible, con su nombre y la ruta de su ejecutable. Si el proceso no es accesible, MUST conservar la conexión y marcarla como "sin acceso" en lugar de descartarla.

#### Scenario: Proceso propio
- **WHEN** una conexión pertenece a un proceso del usuario actual
- **THEN** la conexión registra el PID, el nombre del proceso y la ruta del ejecutable

#### Scenario: Proceso inaccesible
- **WHEN** una conexión pertenece a un proceso protegido o de otro usuario cuyo nombre no puede leerse
- **THEN** la conexión aparece con su PID y la etiqueta "sin acceso" y no se omite

### Requirement: Exclusión de destinos no relevantes
El sistema SHALL ignorar las conexiones cuyo destino remoto sea una dirección de loopback, link-local o multicast.

#### Scenario: Conexión a loopback
- **WHEN** un proceso tiene una conexión hacia 127.0.0.1 o ::1
- **THEN** esa conexión no aparece en el inventario ni se sondea

### Requirement: Historial de sesión
El sistema SHALL conservar durante toda la sesión cada conexión observada, con la fecha y hora en que se vio por primera y por última vez, aunque la conexión ya se haya cerrado.

#### Scenario: Conexión de corta duración
- **WHEN** una conexión se observa en una lectura y desaparece en la siguiente
- **THEN** sigue en el inventario de la sesión con su `first_seen` y `last_seen` y queda marcada como inactiva

#### Scenario: Conexión repetida
- **WHEN** la misma app vuelve a conectarse al mismo destino
- **THEN** se actualiza el `last_seen` del registro existente en lugar de crear uno duplicado

### Requirement: Resolución de nombre de host con nivel de confianza
El sistema SHALL intentar asociar a cada IP de destino un nombre de host y registrar la fuente y la confianza del nombre: `sni-observado` (alta), `dns-observado` (alta), `usuario` (alta o aproximada), `dns-cache` (alta), `ptr` (aproximada) o `certificado` (aproximada). Cuando haya varias fuentes, MUST prevalecer `sni-observado`, luego `dns-observado`, luego `usuario`, luego `dns-cache`, luego `ptr` y luego `certificado`. Sin fuente disponible, MUST usar solo la IP.

#### Scenario: Caché DNS en Windows
- **WHEN** en Windows la caché DNS del sistema contiene una entrada que resuelve a la IP de destino
- **THEN** el destino usa ese nombre con fuente `dns-cache` y confianza alta

#### Scenario: Resolución inversa validada
- **WHEN** no hay entrada en la caché DNS y la resolución inversa PTR devuelve un nombre que vuelve a resolver a la misma IP
- **THEN** el destino usa ese nombre con fuente `ptr` y confianza aproximada

#### Scenario: Resolución inversa no validada
- **WHEN** la resolución PTR devuelve un nombre que no resuelve de vuelta a la misma IP
- **THEN** ese nombre se descarta

#### Scenario: Nombre desde certificado
- **WHEN** no hay nombre por DNS ni por PTR y un sondeo TLS sin SNI obtiene un certificado
- **THEN** el destino usa el primer nombre DNS del SAN (o el CN) que no pertenezca a un dominio reservado, con fuente `certificado` y confianza aproximada

#### Scenario: SNI observado reemplaza un nombre aproximado
- **WHEN** un destino tiene un nombre `ptr` y la captura pasiva observa un ClientHello hacia esa IP con SNI `api.example.com`
- **THEN** el destino usa `api.example.com` con fuente `sni-observado` y confianza alta

#### Scenario: DNS observado reemplaza un nombre aproximado
- **WHEN** una conexión tiene un nombre `certificado` y la captura observa una respuesta DNS que asocia su IP a `www.youtube.com`
- **THEN** la conexión usa `www.youtube.com` con fuente `dns-observado` y confianza alta

#### Scenario: Conexión nueva tras una resolución observada
- **WHEN** la captura observa la resolución de `mail.google.com` a una IP y, después, aparece una conexión nueva hacia esa IP
- **THEN** la conexión usa `mail.google.com` con fuente `dns-observado` y los sondeos de ese destino usan ese nombre como SNI

#### Scenario: IP compartida por varios nombres
- **WHEN** una conexión ya se llama `www.google.com` por `dns-observado` y después se observa que su misma IP también resuelve `fonts.gstatic.com`
- **THEN** la conexión existente conserva `www.google.com` y solo las conexiones nuevas hacia esa IP usan `fonts.gstatic.com`

#### Scenario: Nombre indicado por el usuario con certificado válido
- **WHEN** el usuario aplica `api.example.com` a un destino y el certificado recibido es válido para ese nombre
- **THEN** el destino usa `api.example.com` con fuente `usuario` y confianza alta

#### Scenario: Nombre indicado por el usuario sin verificar
- **WHEN** el usuario aplica un nombre y el sondeo no obtiene un certificado válido para él (por ejemplo, en SSH o QUIC)
- **THEN** el destino usa ese nombre con fuente `usuario` y confianza aproximada

#### Scenario: SNI observado frente a nombre del usuario
- **WHEN** un destino tiene un nombre `usuario` y después se observa un SNI distinto en una de sus conexiones
- **THEN** esa conexión usa el SNI con fuente `sni-observado`

### Requirement: Enumeración de sockets UDP hacia puertos QUIC
En macOS y Linux, en cada lectura periódica y sin permisos de administrador, el sistema SHALL leer también los sockets UDP conectados cuyo puerto remoto esté en la lista de puertos QUIC (por defecto 443). Cada uno MUST registrarse como conexión con transporte `quic`, con la misma atribución, exclusiones e historial que TCP. En Windows, donde la tabla UDP no expone la dirección remota, QUIC MUST descubrirse solo con la captura pasiva.

#### Scenario: Navegador usando HTTP/3
- **WHEN** Chrome mantiene un socket UDP conectado a `2607:f8b0::200a` puerto 443
- **THEN** el inventario contiene una conexión de Chrome a ese destino con transporte `quic`

#### Scenario: QUIC en Windows sin captura
- **WHEN** en Windows Chrome usa HTTP/3 y la captura está desactivada
- **THEN** esas conexiones QUIC no aparecen en el inventario y la ayuda explica que en Windows requieren la captura

#### Scenario: QUIC en Windows con captura
- **WHEN** en Windows la captura observa un Initial QUIC desde el puerto local 51000 y la tabla UDP indica que ese puerto pertenece a `chrome.exe`
- **THEN** el inventario contiene una conexión QUIC de Chrome hacia el destino capturado

#### Scenario: Socket UDP sin dirección remota
- **WHEN** un proceso tiene un socket UDP en escucha sin dirección remota
- **THEN** ese socket no aparece en el inventario

#### Scenario: Mismo destino por TCP y por QUIC
- **WHEN** una app se conecta al mismo destino y puerto por TCP y por QUIC
- **THEN** el inventario contiene dos registros distintos, uno con transporte `tcp` y otro con `quic`

#### Scenario: QUIC hacia loopback
- **WHEN** un proceso tiene un socket UDP conectado a `127.0.0.1:443`
- **THEN** no aparece en el inventario ni se sondea

### Requirement: Atribución por extremo local
El sistema SHALL conservar, para los sockets abiertos en la última lectura, su dirección y puerto locales, de forma que un flujo identificado por sus extremos local y remoto pueda atribuirse a su conexión y proceso. El sistema MUST permitir solicitar una lectura inmediata fuera del intervalo, con un máximo de una por segundo.

#### Scenario: Atribución de un flujo
- **WHEN** se solicita atribuir el flujo `192.168.1.10:54321 → 1.1.1.1:443/tcp` y ese socket existe en la última lectura
- **THEN** se obtiene la conexión y el proceso dueños del socket

#### Scenario: Ráfaga de solicitudes de lectura inmediata
- **WHEN** se solicitan diez lecturas inmediatas en el mismo segundo
- **THEN** el sistema ejecuta como máximo una lectura adicional en ese segundo

### Requirement: Descarte de nombres de dominios reservados
El sistema MUST descartar los nombres de las fuentes `dns-observado`, `dns-cache`, `ptr` y `certificado` que pertenezcan a dominios reservados que no resuelven en Internet: `.invalid`, `.test`, `.example`, `.localhost` y `.local`. Un nombre descartado se trata como si esa fuente no hubiera dado nombre.

#### Scenario: Certificado de relleno sin SNI
- **WHEN** no hay nombre por DNS ni por PTR y el sondeo sin SNI a una IP de Google obtiene un certificado cuyo único nombre es `invalid2.invalid`
- **THEN** el destino no recibe ningún nombre y se muestra solo su IP

#### Scenario: Certificado con un SAN reservado y otro válido
- **WHEN** el certificado de un sondeo lista primero `host.test` y después `api.example.com`
- **THEN** el destino usa `api.example.com` con fuente `certificado`

#### Scenario: SNI observado con dominio reservado
- **WHEN** la captura observa un ClientHello con SNI `dev.test`
- **THEN** el destino usa `dev.test` con fuente `sni-observado`, porque es el nombre que la aplicación pidió realmente

### Requirement: Nombres de certificado validados
Antes de usar un nombre del SAN o el CN de un certificado como nombre de host, el sistema SHALL comprobar que es un nombre DNS válido: etiquetas de 1 a 63 caracteres con letras, dígitos o guiones, sin guion al principio ni al final de la etiqueta, longitud total de hasta 253 caracteres y, como mucho, un comodín `*.` inicial. Un nombre que no cumpla MUST descartarse y probarse el siguiente; si ninguno cumple, el destino MUST quedarse solo con la IP.

#### Scenario: SAN con caracteres de fórmula
- **WHEN** el certificado obtenido sin SNI tiene como primer SAN `=HYPERLINK(...)` y como segundo `edge.example.com`
- **THEN** el destino usa `edge.example.com` con fuente `certificado`

#### Scenario: Ningún nombre válido
- **WHEN** ningún SAN ni el CN del certificado es un nombre DNS válido
- **THEN** el destino conserva solo la IP
