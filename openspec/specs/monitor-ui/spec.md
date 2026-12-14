# monitor-ui Specification

## Purpose

Presentar en una interfaz gráfica local, actualizada en vivo, el estado PQC de las aplicaciones y conexiones del equipo, con acciones claras, prueba manual y exportación.

## Requirements

### Requirement: Arranque de la GUI
El sistema SHALL abrir al iniciar sin flags una ventana nativa de aplicación de escritorio (Wails v2) que sirve la GUI embebida desde el propio binario, sin archivos externos y sin abrir el navegador del sistema ni exponer un puerto TCP. Opcionalmente, con `--web`, SHALL levantar el servidor HTTP local en `127.0.0.1` y abrir el navegador salvo que se indique `--no-browser`.

#### Scenario: Inicio normal como app de escritorio
- **WHEN** el usuario ejecuta la aplicación sin flags (o abre `pqc-monitor.app` / `pqc-monitor.exe`)
- **THEN** se abre la ventana nativa de `pqc-monitor` con la GUI embebida y no se abre ningún navegador externo

#### Scenario: Modo servidor web opcional
- **WHEN** el usuario ejecuta el binario con `--web --no-browser`
- **THEN** se levanta el servidor HTTP local en `127.0.0.1`, la URL con token se imprime en la terminal y el navegador no se abre

### Requirement: Tarjetas de resumen
La GUI SHALL mostrar siempre estos indicadores:
- apps vistas;
- porcentaje de conexiones `protegida`, con cuántas están confirmadas;
- número de apps con veredicto `actualiza-app`;
- número de destinos sin PQC (`sin-pqc-proveedor`, `legacy` y `sin-cifrar`);
- número de conexiones `posible-downgrade`;
- cobertura: porcentaje de conexiones con un veredicto distinto de `indeterminado`.

#### Scenario: Cálculo de cobertura
- **WHEN** hay 10 conexiones y 2 están en `indeterminado`
- **THEN** la tarjeta de cobertura muestra 80 %

#### Scenario: Protegidas confirmadas
- **WHEN** hay 4 conexiones `protegida` y 3 tienen evidencia `observada`
- **THEN** la tarjeta de protección indica que 3 de ellas están confirmadas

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

### Requirement: Marcado de datos aproximados
La GUI SHALL distinguir visualmente los nombres de host con confianza aproximada, las capacidades de cliente con confianza media y los veredictos con evidencia `estimada` frente a los de evidencia `observada`. Para los destinos `desconocido` por falta de hostname, SHALL ofrecer probarlos manualmente con un nombre.

#### Scenario: Nombre aproximado
- **WHEN** un destino tiene un nombre obtenido por PTR
- **THEN** el nombre aparece marcado como aproximado

#### Scenario: Destino sin hostname
- **WHEN** un destino quedó `desconocido` porque el servidor rechazó el sondeo sin SNI
- **THEN** la fila ofrece abrir la prueba manual con ese destino precargado

#### Scenario: Veredicto observado
- **WHEN** una conexión tiene evidencia `observada`
- **THEN** su veredicto lleva una marca de "observado" y el detalle muestra los grupos ofrecidos por el cliente y el grupo elegido

### Requirement: Vista de conexiones con filtros
La GUI SHALL mostrar una tabla de todas las conexiones de la sesión con una columna de transporte (`tcp` o `quic`) y con búsqueda por app, dominio o IP. SHALL ofrecer estos filtros por veredicto: todos, solo sin PQC, solo protegidas, actualiza la app y posible downgrade.

#### Scenario: Filtro sin PQC
- **WHEN** el usuario activa el filtro "solo sin PQC"
- **THEN** la tabla muestra solo las conexiones con veredicto `sin-pqc-proveedor`, `legacy` o `sin-cifrar`

#### Scenario: Búsqueda
- **WHEN** el usuario escribe "github" en el buscador
- **THEN** la tabla muestra solo las conexiones cuya app, nombre o IP contiene "github"

#### Scenario: Conexiones QUIC
- **WHEN** Chrome tiene una conexión QUIC y otra TCP al mismo destino
- **THEN** la tabla muestra dos filas, con transporte `quic` y `tcp`

#### Scenario: Filtro de posible downgrade
- **WHEN** el usuario activa el filtro "posible downgrade"
- **THEN** la tabla muestra solo las conexiones con veredicto `posible-downgrade`

### Requirement: Prueba manual desde la GUI
La GUI SHALL permitir que el usuario introduzca `host[:puerto]`, elija opcionalmente QUIC como transporte, ejecute un sondeo manual y vea el resultado detallado, y SHALL conservar el historial de pruebas de la sesión.

#### Scenario: Prueba exitosa
- **WHEN** el usuario prueba `cloudflare.com`
- **THEN** la GUI muestra la versión TLS, el grupo negociado, el certificado y el estado del servidor, y añade la prueba al historial

#### Scenario: Prueba QUIC
- **WHEN** el usuario prueba `cloudflare.com` con la opción QUIC marcada
- **THEN** se muestra el resultado del sondeo QUIC con transporte `quic` y el grupo elegido por el servidor

### Requirement: Validación previa y guía interactiva al activar captura
Cuando el usuario pulse «Activar captura» o «Ver permisos», la GUI SHALL consultar el diagnóstico previo del sistema operativo antes de intentar iniciar la captura y mostrar sus resultados en el modal de captura. Si el equipo no cumple algún requisito, MUST presentar la lista de comprobaciones con su estado, pasos concretos con comandos copiables en un clic y un botón para volver a verificar sin cerrar la aplicación.

#### Scenario: Activación con requisitos cumplidos
- **WHEN** el usuario pulsa «Activar captura» y el diagnóstico previo devuelve `ready: true`
- **THEN** el modal muestra el resumen de privacidad/alcance junto con las comprobaciones en estado correcto y permite confirmar para activar la captura

#### Scenario: Activación con requisitos faltantes
- **WHEN** el usuario pulsa «Activar captura» y el diagnóstico previo devuelve `ready: false`
- **THEN** el modal muestra qué requisitos fallaron, ofrece botones para copiar cada comando de solución y permite pulsar «Verificar de nuevo» para reevaluar el estado del sistema operativo

#### Scenario: Re-verificación exitosa tras corregir permisos
- **WHEN** el usuario corrige los permisos en su sistema operativo y pulsa «Verificar de nuevo» en el modal
- **THEN** la GUI vuelve a consultar el diagnóstico previo, actualiza el checklist a listo y habilita activar la captura directamente desde el mismo modal

### Requirement: Ayuda integrada
La GUI SHALL incluir una sección de ayuda que explique:
- qué es *harvest now, decrypt later*;
- qué es la PQC híbrida;
- qué mide la herramienta y qué no: capacidad estimada frente a negociación observada, que la captura es opcional y solo lee handshakes, el QUIC observado mediante sockets UDP conectados y los procesos sin acceso;
- aviso de que la captura solo observa handshakes nuevos y que reiniciar una app con conexiones previas suele marcarla como `observada`;
- cómo activar la captura en cada sistema operativo;
- una leyenda de cada veredicto.

#### Scenario: Consulta de limitaciones
- **WHEN** el usuario abre la ayuda con la captura desactivada
- **THEN** se indica explícitamente que los veredictos son estimaciones y que la negociación real solo se observa con la captura activada

#### Scenario: Explicación de reinicio de aplicaciones para observar handshakes
- **WHEN** el usuario consulta la sección de ayuda sobre captura pasiva
- **THEN** se explica que las conexiones abiertas antes de activar la captura siguen como estimadas y que reiniciar la aplicación normalmente provoca un nuevo handshake observable que la marca como observada

### Requirement: Actualización en vivo
La GUI SHALL reflejar sin recargar las conexiones nuevas y los resultados de sondeo mediante eventos nativos en la app de escritorio (y SSE en modo `--web`). El backend MUST agrupar los cambios para emitir como máximo una actualización cada 500 ms.

#### Scenario: Nueva conexión
- **WHEN** una app abre una conexión nueva hacia un destino TLS
- **THEN** la conexión aparece en la GUI en la siguiente lectura sin recargar, primero como pendiente y después con su veredicto

#### Scenario: Reconexión en modo web
- **WHEN** en modo `--web` el canal SSE se interrumpe y luego se restablece
- **THEN** la GUI vuelve a pedir el estado completo y continúa actualizándose

### Requirement: Exportación
El sistema SHALL permitir exportar el inventario de la sesión en estos formatos:
- JSON, completo;
- CSV, con una fila por conexión;
- Markdown, un reporte legible con el resumen y las apps ordenadas por riesgo;
- CBOM CycloneDX 1.6 (`.cdx.json`).

En la app de escritorio se usa un diálogo nativo de guardado y en modo `--web`, descarga HTTP.

#### Scenario: Exportar CSV
- **WHEN** el usuario elige exportar en CSV
- **THEN** se guarda o descarga un archivo con una fila por conexión y columnas de app, PID, destino, transporte, protocolo, KEX o grupo, certificado, estado del servidor, capacidad del cliente, veredicto y evidencia

#### Scenario: Exportar reporte
- **WHEN** el usuario elige exportar el reporte Markdown
- **THEN** se guarda o descarga un documento con las tarjetas de resumen, las apps ordenadas por riesgo con su acción recomendada y la sección de limitaciones

#### Scenario: Exportar CBOM
- **WHEN** el usuario elige exportar el CBOM
- **THEN** se guarda o descarga un archivo `.cdx.json` CycloneDX 1.6 con el inventario criptográfico de la sesión

### Requirement: Tema claro y oscuro
La GUI SHALL usar tema claro u oscuro según la preferencia del sistema operativo.

#### Scenario: Sistema en modo oscuro
- **WHEN** el sistema operativo está en modo oscuro
- **THEN** la GUI se muestra con el tema oscuro

### Requirement: Control y estado de la captura pasiva
La GUI SHALL mostrar en todo momento el estado de la captura (`desactivada`, `activa` o `no-disponible`) y ofrecer un control para activarla o desactivarla durante la sesión. Antes de la primera activación, MUST explicar qué metadatos se leen, que nada se guarda en disco y que no se piden privilegios. Si la captura no está disponible, MUST mostrar el motivo y los pasos para conceder el permiso en el sistema operativo actual.

#### Scenario: Primera activación
- **WHEN** el usuario activa la captura por primera vez en la sesión
- **THEN** la GUI muestra la explicación de alcance y privacidad y solo inicia la captura cuando el usuario la confirma

#### Scenario: Captura no disponible en Linux
- **WHEN** el usuario activa la captura en Linux y el binario no tiene `cap_net_raw`
- **THEN** el indicador muestra `no-disponible` y la GUI muestra el comando `setcap` necesario, sin ejecutarlo
