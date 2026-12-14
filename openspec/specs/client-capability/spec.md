# client-capability Specification

## Purpose

Estimar si una aplicación local ofrece criptografía post-cuántica cuando se conecta, para distinguir las apps que deben actualizarse de las que dependen del proveedor.

## Requirements

### Requirement: Resultado de capacidad del cliente
El sistema SHALL asignar a cada aplicación una capacidad PQC por protocolo: `soporta`, `no soporta` o `desconocido`. Junto con ella MUST registrar la fuente de la estimación o la observación, la confianza (`observada`, `alta` o `media`) y, si se conoce, la versión detectada. El protocolo QUIC MUST tratarse como TLS para la estimación.

#### Scenario: Sin información
- **WHEN** la app no es un binario Go, no aparece en la base de conocimiento, no se puede leer su versión y no hay handshakes observados
- **THEN** su capacidad es `desconocido`, con la fuente "sin datos"

#### Scenario: Conexión QUIC de una app conocida
- **WHEN** Chrome 156 tiene una conexión con transporte `quic`
- **THEN** su capacidad para esa conexión se estima con la entrada TLS de la base de conocimiento

### Requirement: Detección de binarios Go
El sistema SHALL leer la versión de Go embebida en el ejecutable de la app. Si es Go 1.24 o superior, MUST asignar `soporta` para TLS con confianza `media`. Si es anterior a Go 1.24, MUST asignar `no soporta` para TLS con confianza `media`.

#### Scenario: Binario Go moderno
- **WHEN** el ejecutable de una conexión se compiló con Go 1.25
- **THEN** la capacidad TLS es `soporta`, con fuente "Go 1.25" y confianza `media`

#### Scenario: Binario Go antiguo
- **WHEN** el ejecutable se compiló con Go 1.22
- **THEN** la capacidad TLS es `no soporta`, con fuente "Go 1.22"

### Requirement: Base de conocimiento de aplicaciones
El sistema SHALL incluir una base de conocimiento embebida que identifica apps por nombre de ejecutable y sistema operativo, e indica la versión mínima con PQC, el algoritmo y una URL de fuente. MUST aceptar un archivo adicional del usuario cuyas entradas tienen prioridad sobre las embebidas.

#### Scenario: App conocida con versión suficiente
- **WHEN** Chrome se detecta en una versión igual o superior a la mínima de la base de conocimiento
- **THEN** la capacidad TLS es `soporta` con confianza `alta` y la fuente apunta a la entrada de la base de conocimiento

#### Scenario: App conocida con versión insuficiente
- **WHEN** una app conocida se detecta en una versión inferior a la mínima
- **THEN** la capacidad es `no soporta` y se registra la versión mínima recomendada

#### Scenario: Entrada del usuario
- **WHEN** el usuario carga un archivo adicional con una entrada para la misma app
- **THEN** se usa la entrada del usuario en lugar de la embebida

#### Scenario: Entrada sin fuente
- **WHEN** la base de conocimiento embebida se valida en las pruebas
- **THEN** toda entrada que no tenga URL de fuente hace fallar la validación

### Requirement: Detección de versión de la aplicación
El sistema SHALL obtener la versión de la app desde el recurso de versión del ejecutable en Windows y desde el `Info.plist` del bundle `.app` que la contiene en macOS. En Linux MUST reportar la versión como desconocida, salvo en binarios Go y OpenSSH.

#### Scenario: Versión en Windows
- **WHEN** en Windows se detecta `chrome.exe`
- **THEN** la versión se toma del recurso de versión del archivo

#### Scenario: Versión en macOS
- **WHEN** en macOS se detecta un ejecutable dentro de `Google Chrome.app`
- **THEN** la versión se toma de `CFBundleShortVersionString` del `Info.plist` del bundle

#### Scenario: App no Go en Linux
- **WHEN** en Linux se detecta una app que no es binario Go ni OpenSSH
- **THEN** la versión es desconocida y la capacidad se basa solo en la base de conocimiento, si aplica sin versión

### Requirement: Versión del cliente OpenSSH
El sistema SHALL obtener la versión del cliente `ssh` ejecutando `-V` sobre la ruta exacta del ejecutable observado. MUST NOT ejecutar ningún otro binario para detectar versiones.

#### Scenario: Cliente OpenSSH con ML-KEM
- **WHEN** el proceso `ssh` de una conexión es OpenSSH 10.0
- **THEN** la capacidad SSH es `soporta`, con fuente "OpenSSH 10.0"

#### Scenario: No se ejecutan otras apps
- **WHEN** se detecta cualquier app distinta del cliente `ssh`
- **THEN** el sistema no ejecuta su binario para obtener la versión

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
