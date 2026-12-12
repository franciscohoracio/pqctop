# Spec Delta

## ADDED Requirements

### Requirement: Iconos universales de aplicación
La GUI SHALL mostrar un icono visual junto al nombre de cada aplicación que funcione de forma uniforme en macOS, Windows y Linux sin recursos externos ni llamadas nativas del sistema operativo. El icono MUST resolverse mediante tres niveles: icono reconocible para aplicaciones conocidas, icono de categoría para navegadores, herramientas CLI y componentes del sistema, y un monograma determinístico por iniciales para cualquier otra aplicación.

#### Scenario: Aplicación conocida
- **WHEN** aparece una aplicación reconocida como Google Chrome, Mozilla Firefox, Safari u OpenSSH en la tabla de aplicaciones
- **THEN** la fila muestra el icono correspondiente junto al nombre de la aplicación

#### Scenario: Componente del sistema o herramienta CLI
- **WHEN** aparece un componente del sistema como `trustd` o una herramienta de línea de comandos como `curl`
- **THEN** la fila muestra el icono de categoría correspondiente (sistema o terminal) junto al nombre

#### Scenario: Aplicación desconocida
- **WHEN** aparece una aplicación sin icono específico ni categoría asignada
- **THEN** la fila muestra un monograma con sus iniciales y un color determinístico consistente entre recargas

### Requirement: Agrupación de componentes del sistema
El sistema SHALL clasificar cada aplicación como aplicación de usuario o componente del sistema operativo mediante reglas multiplataforma válidas para macOS, Windows y Linux, preservando las herramientas interactivas del usuario como aplicaciones. La GUI MUST mostrar las aplicaciones arriba y los componentes del sistema debajo bajo un separador colapsable con contador, ordenados por riesgo en cada bloque y marcados con la etiqueta `Sistema`.

#### Scenario: Separación visual por tipo
- **WHEN** la sesión contiene tanto aplicaciones de usuario (como OpenSSH o Google Chrome) como componentes del sistema (como `trustd` o `com.apple.WebKit.Networking`)
- **THEN** las aplicaciones de usuario aparecen en el bloque superior ordenadas por riesgo y los componentes del sistema aparecen debajo bajo el separador `Componentes del sistema` ordenados por riesgo con etiqueta `Sistema`

#### Scenario: Contraer y expandir componentes del sistema
- **WHEN** el usuario hace clic en la cabecera divisoria de `Componentes del sistema`
- **THEN** la tabla oculta o muestra las filas de componentes del sistema conservando visible el contador y manteniendo intacto el bloque superior de aplicaciones

#### Scenario: Clasificación multiplataforma sin falsos positivos de herramientas de usuario
- **WHEN** se evalúan procesos del sistema operativo en macOS (`/System/...`, `/usr/libexec/trustd`), Windows (`C:\Windows\System32\svchost.exe`) y Linux (`/usr/lib/systemd/systemd-resolved`) junto con `ssh` (`/usr/bin/ssh`) y `Safari`
- **THEN** los daemons del sistema se marcan como componentes del sistema mientras `OpenSSH` y `Safari` permanecen como aplicaciones de usuario

## MODIFIED Requirements

### Requirement: Vista por aplicación
La GUI SHALL mostrar como vista principal una fila por app, ordenadas de mayor a menor severidad del peor veredicto dentro de su grupo. La columna de aplicación MUST mostrar únicamente el icono universal, el nombre truncado con puntos suspensivos si excede el ancho y la etiqueta `Sistema` cuando aplique, sin la ruta del ejecutable. Cada fila MUST incluir además: versión, capacidad PQC del cliente con su fuente, destinos, distribución por veredicto, peor veredicto y acción recomendada.

#### Scenario: Orden por riesgo
- **WHEN** una app tiene peor veredicto `sin-cifrar` y otra tiene `protegida`
- **THEN** la app con `sin-cifrar` aparece antes

#### Scenario: Ruta larga de ejecutable sin romper el layout
- **WHEN** un proceso tiene una ruta de ejecutable extensa sin espacios como `/System/Volumes/Preboot/Cryptexes/OS/System/Library/Frameworks/WebKit.framework/Versions/A/XPCServices/com.apple.WebKit.Networking.xpc/Contents/MacOS/com.apple.WebKit.Networking`
- **THEN** la columna de aplicación muestra solo el icono y el nombre truncado con puntos suspensivos si es necesario, sin desplazar fuera de pantalla el resto de columnas ni deformar la altura de las filas

#### Scenario: Detalle de app
- **WHEN** el usuario selecciona una app
- **THEN** el panel de detalle muestra la ficha técnica de la aplicación (incluyendo si es componente del sistema, versión, fuente de capacidad y ruta completa del ejecutable legible con acción para copiarla) junto con la lista de sus destinos con protocolo, KEX o grupo, certificado o banner SSH, nombre con su confianza, primera y última vez visto, y la explicación del veredicto
