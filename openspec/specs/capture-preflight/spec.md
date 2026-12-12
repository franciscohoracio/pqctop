# capture-preflight Specification

## Purpose

Evaluar de forma previa, en solo lectura y sin elevación de privilegios, si el sistema operativo cumple los requisitos técnicos y de permisos necesarios para iniciar la captura pasiva de handshakes, ofreciendo un diagnóstico detallado y pasos exactos para resolver carencias.

## Requirements

### Requirement: Diagnóstico previo en solo lectura y sin elevación
El sistema SHALL ejecutar una comprobación previa de requisitos de captura únicamente bajo demanda, usando operaciones de solo lectura sobre el estado actual del sistema operativo. MUST NOT solicitar elevación de privilegios, modificar permisos, instalar componentes ni dejar dispositivos de captura abiertos tras finalizar el diagnóstico.

#### Scenario: Comprobación sin efectos secundarios
- **WHEN** se ejecuta el diagnóstico previo en un equipo sin permisos de captura
- **THEN** el diagnóstico devuelve el resultado sin solicitar contraseña, sin ejecutar comandos privilegiados y sin dejar sockets ni dispositivos abiertos

### Requirement: Estructura del reporte de diagnóstico previo
El sistema SHALL devolver un reporte estructurado que incluya el sistema operativo detectado, un indicador booleano de disponibilidad (`ready`), un resumen legible del resultado, una lista ordenada de comprobaciones individuales (cada una con estado `ok`, `warn` o `fail` y detalle) y una lista de pasos de remediación contextuales con comandos copiables cuando el equipo no esté listo.

#### Scenario: Sistema listo para capturar
- **WHEN** todas las comprobaciones obligatorias del sistema operativo pasan
- **THEN** el reporte marca `ready` como verdadero, lista las comprobaciones en estado `ok` y no exige pasos bloqueantes de remediación

#### Scenario: Sistema con requisitos faltantes
- **WHEN** una o más comprobaciones obligatorias fallan
- **THEN** el reporte marca `ready` como falso, identifica las comprobaciones en estado `fail` con su motivo concreto y devuelve los pasos de remediación específicos para el entorno actual

### Requirement: Diagnóstico específico de macOS
En macOS, el diagnóstico previo SHALL comprobar si existen interfaces de red activas elegibles, el estado de los dispositivos `/dev/bpf*`, la existencia del grupo `access_bpf` o de *ChmodBPF*, la pertenencia del usuario actual a dicho grupo (tanto configurada como activa en la sesión) y si el proceso puede abrir un dispositivo BPF en modo lectura.

#### Scenario: Falta ChmodBPF o el grupo access_bpf en macOS
- **WHEN** en macOS `/dev/bpf0` no es legible por el usuario y no existe el grupo `access_bpf` o *ChmodBPF*
- **THEN** el diagnóstico reporta `ready` como falso, señala la falta de *ChmodBPF* y ofrece instrucciones copiables para instalarlo (por ejemplo vía Homebrew o paquete de Wireshark) y reiniciar sesión

#### Scenario: Usuario en access_bpf sin recargar sesión en macOS
- **WHEN** en macOS el usuario figura en el grupo `access_bpf` en la configuración del sistema pero el grupo aún no está activo en la sesión del proceso actual y falla la lectura de `/dev/bpf*`
- **THEN** el diagnóstico indica específicamente que debe cerrar sesión y volver a entrar (o reiniciar el equipo) para que el cambio de grupo surta efecto

#### Scenario: Acceso BPF disponible en macOS
- **WHEN** en macOS hay al menos una interfaz de red elegible y el proceso puede abrir y cerrar inmediatamente un dispositivo `/dev/bpf*` en modo lectura
- **THEN** el diagnóstico reporta `ready` como verdadero con todas las comprobaciones obligatorias en `ok`

### Requirement: Diagnóstico específico de Linux
En Linux, el diagnóstico previo SHALL comprobar si existen interfaces de red activas elegibles y si el proceso cuenta con la capacidad efectiva `CAP_NET_RAW` (o acceso para abrir `AF_PACKET`). Cuando falte la capacidad, MUST generar el comando `setcap` usando la ruta real del ejecutable actual.

#### Scenario: Falta cap_net_raw en Linux
- **WHEN** en Linux el proceso actual carece de la capacidad efectiva `CAP_NET_RAW`
- **THEN** el diagnóstico reporta `ready` como falso, indica la ausencia de `CAP_NET_RAW` y proporciona el comando `sudo setcap cap_net_raw+ep` apuntando a la ruta real del ejecutable en ejecución

#### Scenario: Capacidad cap_net_raw presente en Linux
- **WHEN** en Linux existen interfaces elegibles y el proceso dispone de `CAP_NET_RAW` efectiva
- **THEN** el diagnóstico reporta `ready` como verdadero

### Requirement: Diagnóstico específico de Windows
En Windows, el diagnóstico previo SHALL comprobar si Npcap está instalado (`wpcap.dll` presente) y si el usuario actual puede enumerar y abrir adaptadores sin privilegios de administrador, distinguiendo entre Npcap no instalado y Npcap restringido a administradores.

#### Scenario: Npcap no instalado en Windows
- **WHEN** en Windows no existe la biblioteca de Npcap en el sistema
- **THEN** el diagnóstico reporta `ready` como falso, indica que Npcap no está instalado y muestra los pasos para instalarlo desde `https://npcap.com` sin restringir el acceso a administradores

#### Scenario: Npcap restringido a administradores en Windows
- **WHEN** en Windows Npcap está instalado pero rechaza el acceso de enumeración o apertura al usuario sin elevación
- **THEN** el diagnóstico reporta `ready` como falso, indica que Npcap está restringido a administradores y explica cómo reinstalarlo desmarcando esa restricción

### Requirement: Exposición local del diagnóstico previo
El sistema SHALL exponer el diagnóstico previo tanto a través de la capa nativa de escritorio como mediante el endpoint HTTP `GET /api/capture/preflight` en modo `--web`, sujeto a las mismas reglas de autenticación y seguridad local que el resto de la API.

#### Scenario: Consulta autorizada en modo web
- **WHEN** la GUI en modo `--web` solicita `GET /api/capture/preflight` con una sesión local autenticada
- **THEN** el servidor responde HTTP 200 con el JSON del diagnóstico previo actualizado

#### Scenario: Consulta sin autorización en modo web
- **WHEN** una petición a `GET /api/capture/preflight` no incluye el token de sesión válido
- **THEN** el servidor rechaza la petición con HTTP 401
