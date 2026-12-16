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
- número de apps con al menos un destino `actualiza-app`, aunque no sea su peor veredicto;
- número de destinos sin PQC (`sin-pqc-proveedor`, `legacy` y `sin-cifrar`);
- número de conexiones `posible-downgrade`;
- cobertura: porcentaje de conexiones con un veredicto distinto de `indeterminado`.

#### Scenario: Cálculo de cobertura
- **WHEN** hay 10 conexiones y 2 están en `indeterminado`
- **THEN** la tarjeta de cobertura muestra 80 %

#### Scenario: Protegidas confirmadas
- **WHEN** hay 4 conexiones `protegida` y 3 tienen evidencia `observada`
- **THEN** la tarjeta de protección indica que 3 de ellas están confirmadas

#### Scenario: App por actualizar con un veredicto peor
- **WHEN** la única app de la sesión tiene un destino `sin-cifrar` y otro `actualiza-app`
- **THEN** la tarjeta de apps por actualizar muestra 1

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
La GUI SHALL mostrar una tabla de todas las conexiones de la sesión con una columna de transporte (`tcp` o `quic`) y con búsqueda por app, dominio o IP. SHALL ofrecer estos filtros por veredicto: todos, solo sin PQC, solo protegidas, actualiza la app, posible downgrade e indeterminadas.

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

#### Scenario: Filtro de indeterminadas
- **WHEN** el usuario activa el filtro "indeterminadas"
- **THEN** la tabla muestra solo las conexiones con veredicto `indeterminado`, cada una con su causa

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

### Requirement: CSV sin inyección de fórmulas
La exportación CSV SHALL anteponer un apóstrofo (`'`) a toda celda cuyo primer carácter sea `=`, `+`, `-`, `@`, tabulador o retorno de carro, para que ninguna hoja de cálculo la interprete como fórmula. Las celdas que no empiecen por esos caracteres MUST escribirse sin cambios.

#### Scenario: Nombre de host malicioso
- **WHEN** un destino tiene el nombre `=HYPERLINK("http://evil.example","x")`
- **THEN** su celda `destino` empieza por `'=HYPERLINK(` y una hoja de cálculo la muestra como texto

#### Scenario: Valores normales
- **WHEN** una fila tiene app `Google Chrome`, destino `cloudflare.com:443` y grupo `X25519MLKEM768`
- **THEN** esas celdas se escriben tal cual, sin apóstrofo

### Requirement: Markdown sin enlaces ni HTML inyectados
El reporte Markdown SHALL escapar en los valores que vienen de la red o del sistema operativo (nombres de app y de host, banners, certificados, motivos) los caracteres que permiten crear enlaces, imágenes, código o HTML (`[`, `]`, `(`, `)`, `<`, `>`, `` ` ``, `!`, `*`, `_`, `|`) y reemplazar los saltos de línea por espacios.

#### Scenario: Nombre con sintaxis de enlace
- **WHEN** un destino tiene el nombre `[click](http://evil.example)`
- **THEN** el reporte muestra ese texto literal y no genera un enlace

### Requirement: Exportar CBOM anónimo desde la GUI
La GUI SHALL ofrecer, junto a la exportación CBOM, una opción «CBOM anónimo» que genere el CBOM con el nombre del equipo y el directorio personal de las rutas sustituidos, tanto en la app de escritorio (diálogo nativo) como en modo `--web` (descarga HTTP).

#### Scenario: Exportar CBOM anónimo en escritorio
- **WHEN** el usuario elige «CBOM anónimo» en la app de escritorio
- **THEN** se abre el diálogo nativo de guardado con un nombre de archivo `.cdx.json` y el archivo guardado no contiene el nombre del equipo ni el nombre del usuario

#### Scenario: Exportar CBOM anónimo en modo web
- **WHEN** el usuario elige «CBOM anónimo» en modo `--web`
- **THEN** el navegador descarga un `.cdx.json` anonimizado

### Requirement: Tarjetas como accesos directos
Cada tarjeta de resumen SHALL abrir, con ratón o teclado, la vista y el filtro que corresponden a su cifra, borrando la búsqueda previa de esa vista. El número de elementos mostrados MUST coincidir con la cifra de la tarjeta.

#### Scenario: Destinos sin PQC
- **WHEN** la tarjeta «Destinos sin PQC» muestra 17 y el usuario la pulsa
- **THEN** se abre Conexiones con el filtro "solo sin PQC" y 17 filas

#### Scenario: Apps por actualizar
- **WHEN** el usuario pulsa la tarjeta «Apps por actualizar»
- **THEN** se abre Apps mostrando solo las apps con al menos un destino `actualiza-app`

#### Scenario: Cobertura
- **WHEN** el usuario pulsa la tarjeta «Cobertura»
- **THEN** se abre Conexiones con el filtro "indeterminadas"

### Requirement: Desglose de indeterminadas
La GUI SHALL mostrar junto a la cobertura cuántas conexiones indeterminadas hay por causa, omitiendo las causas sin conexiones, y MUST mostrar en cada conexión `indeterminado` su causa y su siguiente paso.

#### Scenario: Varias causas
- **WHEN** hay 3 conexiones en puertos no auditados y 2 sin nombre
- **THEN** la tarjeta de cobertura indica 3 por puerto no auditado y 2 por falta de nombre

#### Scenario: Sin indeterminadas
- **WHEN** todas las conexiones tienen un veredicto determinado
- **THEN** la tarjeta indica que no hay indeterminadas

### Requirement: Búsqueda y filtros en Apps
La vista de apps SHALL ofrecer búsqueda por nombre de app, ejecutable o destino, y los filtros: todas, por actualizar y "puedes actuar tú" (apps con algún hallazgo de responsable `usuario`). El filtro activo MUST ser visible y poder quitarse.

#### Scenario: Buscar por destino
- **WHEN** el usuario escribe "github" en el buscador de Apps
- **THEN** se muestran las apps cuyo nombre o ejecutable contiene "github" y las que tienen un destino que lo contiene

#### Scenario: Sin resultados
- **WHEN** ninguna app cumple la búsqueda y el filtro
- **THEN** la tabla lo indica y ofrece quitar ambos

### Requirement: Orden por columna en Apps
La vista de apps SHALL abrirse con el orden por riesgo y permitir cambiarlo por nombre, versión, número de destinos o peor veredicto en ambos sentidos, siempre dentro de cada bloque (apps y componentes del sistema). MUST poder volverse al orden por riesgo. La columna y el sentido activos MUST indicarse también a los lectores de pantalla.

#### Scenario: Ordenar por destinos
- **WHEN** el usuario elige ordenar por destinos de mayor a menor
- **THEN** cada bloque se ordena por su número de destinos y los componentes del sistema siguen debajo

### Requirement: Hallazgos en el detalle de app
El detalle de una app SHALL mostrar sus hallazgos antes de la lista de destinos, agrupados por responsable bajo los títulos «Puedes arreglarlo tú», «Depende del proveedor» y «Por verificar», en ese orden y sin los grupos vacíos.

#### Scenario: App con hallazgos de dos responsables
- **WHEN** una app tiene destinos `actualiza-app` y `sin-pqc-proveedor`
- **THEN** el detalle muestra «Puedes arreglarlo tú» con la actualización y, debajo, «Depende del proveedor» con los destinos sin PQC

### Requirement: Destinos agrupados en el detalle
El detalle de una app SHALL agrupar sus conexiones por nombre de host, o por IP si no hay nombre. Cada grupo MUST mostrar su peor veredicto y su número de conexiones, empezar contraído y desplegar las conexiones al pulsarlo. Los grupos MUST ordenarse de mayor a menor severidad. Con un solo grupo, MUST mostrarse desplegado.

#### Scenario: Varias IPs del mismo nombre
- **WHEN** Chrome tiene 12 conexiones a distintas IPs de `www.example.com`
- **THEN** el detalle muestra un solo grupo `www.example.com` con 12 conexiones

#### Scenario: Problemas primero
- **WHEN** una app tiene un grupo `protegida` y otro `sin-cifrar`
- **THEN** el grupo `sin-cifrar` aparece primero

### Requirement: Resolver un destino desde la prueba manual
Al abrir la prueba manual desde una conexión, la GUI SHALL indicar a qué destino se aplicará el resultado y permitir cancelar esa asociación. Al terminar, MUST informar si el resultado se aplicó o por qué no. La opción MUST ofrecerse en las conexiones con causa `falta-nombre`, y en las de causa `error` sin un nombre de confianza alta.

#### Scenario: Resultado aplicado
- **WHEN** el usuario abre la prueba desde `203.0.113.10:443`, escribe `api.example.com` y el sondeo clasifica el servidor
- **THEN** la GUI confirma que se aplicó a `203.0.113.10:443` y la conexión muestra su nuevo veredicto

#### Scenario: Puerto distinto
- **WHEN** el usuario cambia el puerto por otro distinto al de la conexión
- **THEN** la prueba se ejecuta como independiente y la GUI indica que no se aplicó

#### Scenario: Procedencia del nombre
- **WHEN** una conexión tiene un nombre con fuente `usuario`
- **THEN** la GUI indica que lo introdujo el usuario y lo marca como aproximado si su confianza no es alta

### Requirement: Menú de exportación
La GUI SHALL reunir todos los formatos de exportación en un único botón «Exportar» que abra un menú con una descripción breve de cada uno. El menú MUST poder usarse con el teclado y cerrarse con Escape o al pulsar fuera.

#### Scenario: Exportar desde el menú
- **WHEN** el usuario abre «Exportar» y elige CSV
- **THEN** se exporta el CSV igual que antes y el menú se cierra

#### Scenario: Formatos disponibles
- **WHEN** el usuario abre el menú
- **THEN** aparecen JSON, CSV, Markdown, CBOM y CBOM anónimo

### Requirement: Vencimiento del certificado
La GUI SHALL mostrar en el detalle de cada conexión con certificado su fecha de vencimiento y los días restantes, y MUST destacar los certificados vencidos y los que vencen en 30 días o menos. El vencimiento MUST NOT modificar el veredicto PQC.

#### Scenario: Vencimiento próximo
- **WHEN** el certificado de un destino vence en 12 días
- **THEN** el detalle muestra la fecha, indica que faltan 12 días y lo destaca

#### Scenario: Sin certificado
- **WHEN** la conexión es SSH, QUIC o texto claro y no hay certificado
- **THEN** no se muestra ningún vencimiento

### Requirement: Fuente de la capacidad como enlace
Cuando la capacidad del cliente tenga una URL de fuente `http` o `https`, la GUI SHALL mostrarla en el detalle como un enlace con texto descriptivo que se abre en el navegador del sistema. En otro caso, MUST mostrar la fuente como texto.

#### Scenario: App de la base de conocimiento
- **WHEN** el usuario abre el detalle de Google Chrome
- **THEN** la fuente aparece como enlace y no como una URL en el texto

#### Scenario: Capacidad estimada por runtime
- **WHEN** la capacidad proviene de "Electron 43.8.9"
- **THEN** el detalle muestra la versión de la app y, por separado, Electron 43.8.9 como base de la estimación

### Requirement: Procedencia visible
La GUI SHALL mostrar bajo las tarjetas una línea con las conexiones observadas y estimadas, el tiempo de captura de la sesión y los destinos sondeados, con error y no auditados. Los datos MUST coincidir con la procedencia de las exportaciones.

#### Scenario: Sesión sin captura
- **WHEN** la captura no se ha activado en la sesión
- **THEN** la línea indica que todos los veredictos son estimados

#### Scenario: Captura ya desactivada
- **WHEN** la captura estuvo activa 12 minutos y después se desactivó
- **THEN** la línea sigue indicando los 12 minutos y cuántas conexiones se observaron

### Requirement: Actualización en vivo sin interrupciones
Al recibir una actualización, la GUI MUST conservar la búsqueda, los filtros, el orden, la app seleccionada, los grupos desplegados, los menús abiertos, la posición de desplazamiento y el foco del teclado, siempre que el elemento siga existiendo.

#### Scenario: Grupo desplegado
- **WHEN** el usuario tiene desplegado un grupo de destinos y llega una actualización
- **THEN** el grupo sigue desplegado y la lista no salta de posición

#### Scenario: Foco del teclado
- **WHEN** el foco está en la fila de una app y llega una actualización
- **THEN** el foco sigue en la fila de esa app

### Requirement: Filas de apps operables con teclado
La GUI SHALL permitir llegar con el tabulador a cada app y abrir o cerrar su detalle con Intro o Espacio, indicando a los lectores de pantalla si está abierto.

#### Scenario: Abrir el detalle sin ratón
- **WHEN** el foco está en una app y el usuario pulsa Intro
- **THEN** se abre su detalle
