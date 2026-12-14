# Spec Delta

## ADDED Requirements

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

## MODIFIED Requirements

### Requirement: Resolución de nombre de host con nivel de confianza
El sistema SHALL intentar asociar a cada IP de destino un nombre de host y registrar la fuente y la confianza del nombre: `sni-observado` (alta), `dns-cache` (alta), `ptr` (aproximada) o `certificado` (aproximada). Cuando haya varias fuentes, MUST prevalecer `sni-observado`, luego `dns-cache`, luego `ptr` y luego `certificado`. Sin fuente disponible, MUST usar solo la IP.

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
- **THEN** el destino usa el primer nombre DNS del SAN (o el CN) con fuente `certificado` y confianza aproximada

#### Scenario: SNI observado reemplaza un nombre aproximado
- **WHEN** un destino tiene un nombre `ptr` y la captura pasiva observa un ClientHello hacia esa IP con SNI `api.example.com`
- **THEN** el destino usa `api.example.com` con fuente `sni-observado` y confianza alta
