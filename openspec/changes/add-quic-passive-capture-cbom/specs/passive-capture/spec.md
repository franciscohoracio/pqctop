# Spec Delta

## Purpose

Observar, de forma opcional y sin elevar privilegios, los metadatos de handshake TLS, SSH y QUIC de las conexiones del equipo para confirmar qué intercambio de claves se negoció realmente y detectar posibles *downgrades*, sin descifrar ni guardar tráfico de aplicación.

## ADDED Requirements

### Requirement: Captura desactivada por defecto
El sistema MUST NOT capturar paquetes salvo que el usuario active la captura explícitamente con `--capture` o con el ajuste de la GUI. Sin esa activación, el sistema MUST NOT abrir ningún dispositivo ni socket de captura.

#### Scenario: Arranque sin activar la captura
- **WHEN** el usuario inicia la herramienta sin `--capture` y sin haber activado el ajuste
- **THEN** no se abre ningún dispositivo BPF, socket `AF_PACKET` ni adaptador Npcap y todos los veredictos tienen evidencia `estimada`

### Requirement: Captura sin elevación de privilegios
El sistema SHALL usar solo permisos de captura que el sistema operativo ya conceda al usuario: acceso de lectura a `/dev/bpf*` en macOS, la capacidad `cap_net_raw` del binario en Linux o Npcap instalado sin restricción a administradores en Windows. MUST NOT solicitar elevación, instalar drivers ni cambiar permisos del sistema.

#### Scenario: Usuario con acceso a BPF en macOS
- **WHEN** en macOS el usuario pertenece al grupo dueño de `/dev/bpf*` y activa la captura
- **THEN** la captura se inicia sin ningún diálogo de contraseña ni de privilegios

#### Scenario: Sin permiso de captura
- **WHEN** el usuario activa la captura y el sistema operativo deniega el acceso
- **THEN** la herramienta sigue funcionando en modo estimado, el estado de captura es `no-disponible` con el motivo y se muestra cómo conceder el permiso en ese sistema operativo

### Requirement: Estado de la captura
El sistema SHALL exponer el estado de la captura en el snapshot: `desactivada`, `activa` (con las interfaces observadas) o `no-disponible` (con el motivo).

#### Scenario: Captura activa
- **WHEN** la captura se inició correctamente en dos interfaces
- **THEN** el snapshot indica `activa` y lista ambas interfaces

### Requirement: Solo metadatos de handshake
El sistema SHALL extraer únicamente estos metadatos:
- en TLS, del ClientHello y el ServerHello: versión, grupos ofrecidos y `key_share`, grupo elegido y SNI;
- en SSH: listas de KEX de ambos `KEXINIT` y banner;
- en QUIC: los mismos campos TLS, del ClientHello y el ServerHello contenidos en los paquetes Initial.

MUST NOT inspeccionar ni descifrar ningún otro dato.

#### Scenario: Datos de aplicación cifrados
- **WHEN** una conexión TLS ya completó el handshake y transmite datos de aplicación
- **THEN** esos registros se descartan sin analizarlos

#### Scenario: Paquetes QUIC posteriores al Initial
- **WHEN** se capturan paquetes QUIC Handshake o 1-RTT
- **THEN** se descartan sin intentar descifrarlos

### Requirement: Datos capturados solo en memoria
El sistema MUST NOT escribir en disco paquetes, fragmentos de paquetes ni archivos pcap. Los búferes de reensamblado MUST limitarse a 16 KiB por dirección y flujo, y MUST descartarse al extraer los metadatos o tras 10 s sin completar el handshake.

#### Scenario: Cierre con captura activa
- **WHEN** el usuario cierra la herramienta con la captura activa y sin exportar
- **THEN** no queda en disco ningún archivo con paquetes ni metadatos capturados

#### Scenario: Handshake incompleto
- **WHEN** un flujo envía un ClientHello y no llega ServerHello en 10 s
- **THEN** se descarta el búfer del flujo y se conserva solo la oferta del cliente como observación parcial

### Requirement: Reensamblado de handshakes fragmentados
El sistema SHALL reconstruir los ClientHello y ServerHello que ocupen varios segmentos TCP o varios paquetes Initial QUIC, incluidos los frames CRYPTO desordenados, dentro de los límites de memoria definidos.

#### Scenario: ClientHello con clave ML-KEM en dos segmentos
- **WHEN** un ClientHello con `key_share` X25519MLKEM768 llega dividido en dos segmentos TCP
- **THEN** se reconstruye completo y se registra que el cliente ofreció X25519MLKEM768

#### Scenario: Frames CRYPTO desordenados en QUIC
- **WHEN** el ClientHello QUIC llega en frames CRYPTO con offsets desordenados repartidos en dos paquetes Initial
- **THEN** se reordenan por offset y se analiza el ClientHello completo

### Requirement: Negociación observada
Para cada flujo con handshake completo, el sistema SHALL registrar una observación con el protocolo, si el cliente ofreció algún grupo o KEX post-cuántico y el grupo o KEX elegido. En SSH, el KEX elegido MUST calcularse como el primer algoritmo del cliente que también anuncia el servidor (RFC 4253 §7.1).

#### Scenario: TLS 1.3 con grupo híbrido
- **WHEN** el ServerHello selecciona el grupo 0x11ec
- **THEN** la observación registra el grupo elegido `X25519MLKEM768` y que el cliente ofreció PQC

#### Scenario: SSH con ML-KEM negociado
- **WHEN** el cliente lista primero `mlkem768x25519-sha256` y el servidor también lo anuncia
- **THEN** la observación registra `mlkem768x25519-sha256` como KEX elegido

#### Scenario: Retry de HelloRetryRequest
- **WHEN** el servidor responde con HelloRetryRequest pidiendo X25519MLKEM768 y el segundo ServerHello lo confirma
- **THEN** la observación registra X25519MLKEM768 como grupo elegido

### Requirement: Correlación con conexiones y procesos
El sistema SHALL asociar cada observación a la conexión del inventario con la misma dirección y puerto locales y remotos. Si no existe todavía, MUST provocar una lectura inmediata de sockets y, si tampoco la encuentra, conservar la observación hasta 30 s esperando una lectura que la atribuya.

#### Scenario: Conexión corta atribuida
- **WHEN** se captura un handshake de una conexión que se cierra antes de la siguiente lectura periódica
- **THEN** la lectura inmediata la atribuye a su proceso y la conexión aparece en el inventario con su observación

#### Scenario: Observación sin proceso
- **WHEN** pasan 30 s y ninguna lectura encuentra el socket de una observación
- **THEN** la observación aparece en el inventario con la app "sin atribuir"

### Requirement: SNI observado como nombre de host
Cuando el ClientHello capturado contenga SNI, el sistema SHALL usarlo como nombre del destino con fuente `sni-observado` y confianza alta, con prioridad sobre `ptr` y `certificado`.

#### Scenario: Destino detrás de CDN
- **WHEN** un destino solo tenía un nombre PTR aproximado y se captura su ClientHello con SNI `api.example.com`
- **THEN** el destino pasa a llamarse `api.example.com` con confianza alta y los sondeos posteriores usan ese SNI

#### Scenario: ClientHello con ECH
- **WHEN** el ClientHello capturado usa Encrypted Client Hello
- **THEN** se registra el SNI externo marcado como nombre del frontal ECH, no como nombre real del servicio
