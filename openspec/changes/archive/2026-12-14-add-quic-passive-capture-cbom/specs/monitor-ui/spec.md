# Spec Delta

## ADDED Requirements

### Requirement: Control y estado de la captura pasiva
La GUI SHALL mostrar en todo momento el estado de la captura (`desactivada`, `activa` o `no-disponible`) y ofrecer un control para activarla o desactivarla durante la sesión. Antes de la primera activación, MUST explicar qué metadatos se leen, que nada se guarda en disco y que no se piden privilegios. Si la captura no está disponible, MUST mostrar el motivo y los pasos para conceder el permiso en el sistema operativo actual.

#### Scenario: Primera activación
- **WHEN** el usuario activa la captura por primera vez en la sesión
- **THEN** la GUI muestra la explicación de alcance y privacidad y solo inicia la captura cuando el usuario la confirma

#### Scenario: Captura no disponible en Linux
- **WHEN** el usuario activa la captura en Linux y el binario no tiene `cap_net_raw`
- **THEN** el indicador muestra `no-disponible` y la GUI muestra el comando `setcap` necesario, sin ejecutarlo

## MODIFIED Requirements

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
