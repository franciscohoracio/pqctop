# Spec Delta

## MODIFIED Requirements

### Requirement: Resolución de nombre de host con nivel de confianza
El sistema SHALL intentar asociar a cada IP de destino un nombre de host y registrar la fuente y la confianza del nombre: `sni-observado` (alta), `dns-observado` (alta), `dns-cache` (alta), `ptr` (aproximada) o `certificado` (aproximada). Cuando haya varias fuentes, MUST prevalecer `sni-observado`, luego `dns-observado`, luego `dns-cache`, luego `ptr` y luego `certificado`. Sin fuente disponible, MUST usar solo la IP.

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

## ADDED Requirements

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
