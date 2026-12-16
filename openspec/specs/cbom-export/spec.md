# cbom-export Specification

## Purpose

Exportar el inventario criptográfico de la sesión como un CBOM CycloneDX 1.6 válido, para que equipos de seguridad y cumplimiento puedan procesar con herramientas estándar qué aplicaciones usan qué intercambios de claves y cuáles son resistentes a ataques cuánticos.

## Requirements

### Requirement: Documento CycloneDX 1.6
El sistema SHALL generar un documento JSON con `bomFormat` `CycloneDX` y `specVersion` `1.6`, con un `serialNumber` URN UUID nuevo en cada exportación y `metadata` que identifique la herramienta (nombre y versión), la marca de tiempo y el equipo como componente raíz. El documento MUST validar contra el esquema JSON oficial de CycloneDX 1.6.

#### Scenario: Exportación válida
- **WHEN** el usuario exporta el CBOM de una sesión con conexiones TLS, SSH y QUIC
- **THEN** el archivo resultante valida contra el esquema CycloneDX 1.6 sin errores

#### Scenario: Sesión vacía
- **WHEN** el usuario exporta el CBOM sin conexiones observadas
- **THEN** se genera un documento válido con `metadata` y sin componentes criptográficos

### Requirement: Componentes de aplicación
El sistema SHALL incluir un componente de tipo `application` por cada app del inventario, con nombre, versión si se conoce y la ruta del ejecutable como propiedad. MUST NOT incluir PIDs.

#### Scenario: App con versión conocida
- **WHEN** el inventario contiene Google Chrome 156 con dos destinos
- **THEN** el CBOM contiene un componente `application` "Google Chrome" con versión 156

### Requirement: Activos criptográficos de algoritmo
El sistema SHALL incluir un componente `cryptographic-asset` con `assetType` `algorithm` por cada grupo TLS o KEX SSH distinto que se haya negociado u observado. Cada uno lleva su primitiva (`kem` o `key-agree`) y su `nistQuantumSecurityLevel`: 0 para los algoritmos clásicos, 3 para los híbridos con ML-KEM-768 y 5 para los híbridos con ML-KEM-1024. Los algoritmos post-cuánticos que no tengan nivel NIST definido MUST omitir ese campo y llevar la propiedad `pqc-monitor:pqc` = `true`.

#### Scenario: Grupo híbrido
- **WHEN** alguna conexión negoció X25519MLKEM768
- **THEN** el CBOM contiene un único activo `algorithm` X25519MLKEM768 con primitiva `kem` y `nistQuantumSecurityLevel` 3

#### Scenario: Grupo clásico
- **WHEN** alguna conexión negoció X25519
- **THEN** el CBOM contiene un activo `algorithm` X25519 con primitiva `key-agree` y `nistQuantumSecurityLevel` 0

### Requirement: Activos criptográficos de protocolo
El sistema SHALL incluir un componente `cryptographic-asset` con `assetType` `protocol` por cada combinación distinta de protocolo, versión y destino. Los protocolos son `tls` o `ssh`; QUIC se representa como `tls` 1.3 con la propiedad `pqc-monitor:transport` = `quic`. Cada protocolo MUST referenciar sus activos de algoritmo y llevar como propiedades el veredicto y la evidencia (`observada` o `estimada`).

#### Scenario: Destino QUIC
- **WHEN** Chrome tiene una conexión QUIC a un servidor que eligió X25519MLKEM768
- **THEN** el CBOM contiene un protocolo `tls` versión 1.3 con `pqc-monitor:transport` = `quic` que referencia el activo X25519MLKEM768

#### Scenario: Evidencia estimada
- **WHEN** el veredicto de un destino proviene de sondeo y estimación, sin observación
- **THEN** la propiedad `pqc-monitor:evidence` del protocolo vale `estimada`

### Requirement: Activos de certificado
Para cada certificado de servidor obtenido en un sondeo TLS, el sistema SHALL incluir un componente `cryptographic-asset` con `assetType` `certificate`, con sujeto, emisor y fecha de expiración. El certificado MUST referenciar un activo `algorithm` de su algoritmo de firma, que tendrá `nistQuantumSecurityLevel` 0 cuando sea RSA, ECDSA o Ed25519.

#### Scenario: Certificado ECDSA
- **WHEN** un sondeo obtuvo un certificado ECDSA P-256 firmado con ECDSA-SHA256
- **THEN** el CBOM contiene un activo `certificate` con ese sujeto y un algoritmo de firma con nivel cuántico 0

### Requirement: Dependencias entre aplicaciones y protocolos
El sistema SHALL declarar en `dependencies` que cada componente de aplicación depende de los activos de protocolo de sus destinos. El documento MUST NOT contener `bom-ref` duplicados.

#### Scenario: Dos apps hacia el mismo destino
- **WHEN** dos apps usan el mismo destino TLS con la misma configuración
- **THEN** existe un único activo de protocolo para ese destino y ambas apps lo declaran como dependencia

### Requirement: Salida determinista
Dado el mismo snapshot, el sistema SHALL generar el mismo CBOM salvo `serialNumber` y marca de tiempo, con componentes y dependencias en orden estable.

#### Scenario: Comparación entre exportaciones
- **WHEN** se exporta dos veces el mismo snapshot
- **THEN** los documentos solo difieren en `serialNumber` y `metadata.timestamp`

### Requirement: CBOM anonimizado
Cuando se pida anonimizar, el sistema SHALL generar el CBOM sustituyendo el nombre del equipo del componente raíz por `equipo-anonimo` y el directorio personal de cada ruta de ejecutable por `~` (en `/Users/<usuario>`, `/home/<usuario>` y `C:\Users\<usuario>`). También SHALL añadir la propiedad `pqc-monitor:anonymized` = `true` en `metadata`. El resto del inventario MUST ser idéntico al del CBOM sin anonimizar.

#### Scenario: Rutas con usuario
- **WHEN** una app tiene el ejecutable `/Users/ana/Applications/Tool.app/Contents/MacOS/Tool` y se exporta el CBOM anonimizado
- **THEN** la propiedad `pqc-monitor:executable` vale `~/Applications/Tool.app/Contents/MacOS/Tool`

#### Scenario: Nombre del equipo
- **WHEN** el equipo se llama `portatil-ana` y se exporta el CBOM anonimizado
- **THEN** el documento no contiene `portatil-ana` y el componente raíz se llama `equipo-anonimo`

#### Scenario: Sin anonimizar
- **WHEN** se exporta el CBOM sin pedir anonimización
- **THEN** el documento conserva el nombre del equipo y las rutas completas y no lleva la propiedad `pqc-monitor:anonymized`

#### Scenario: Validez del documento anonimizado
- **WHEN** se exporta el CBOM anonimizado de una sesión con conexiones TLS, SSH y QUIC
- **THEN** el documento valida contra el esquema CycloneDX 1.6
