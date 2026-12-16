# Spec Delta

## MODIFIED Requirements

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
