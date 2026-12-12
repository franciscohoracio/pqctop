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
La GUI SHALL mostrar siempre estos indicadores: apps vistas, porcentaje de conexiones `protegida`, número de apps con veredicto `actualiza-app`, número de destinos sin PQC (`sin-pqc-proveedor`, `legacy` y `sin-cifrar`) y la cobertura, que es el porcentaje de conexiones con un veredicto distinto de `indeterminado`.

#### Scenario: Cálculo de cobertura
- **WHEN** hay 10 conexiones y 2 están en `indeterminado`
- **THEN** la tarjeta de cobertura muestra 80 %

### Requirement: Vista por aplicación
La GUI SHALL mostrar como vista principal una fila por app, ordenadas de mayor a menor severidad del peor veredicto. Cada fila MUST incluir: nombre, versión, capacidad PQC del cliente con su fuente, número de destinos, distribución por veredicto, peor veredicto y acción recomendada.

#### Scenario: Orden por riesgo
- **WHEN** una app tiene peor veredicto `sin-cifrar` y otra tiene `protegida`
- **THEN** la app con `sin-cifrar` aparece antes

#### Scenario: Detalle de app
- **WHEN** el usuario selecciona una app
- **THEN** se muestra la lista de sus destinos con protocolo, KEX o grupo, certificado o banner SSH, nombre con su confianza, primera y última vez visto, y la explicación del veredicto

### Requirement: Marcado de datos aproximados
La GUI SHALL distinguir visualmente los nombres de host con confianza aproximada y las capacidades de cliente con confianza media. Para los destinos `desconocido` por falta de hostname, SHALL ofrecer probarlos manualmente con un nombre.

#### Scenario: Nombre aproximado
- **WHEN** un destino tiene un nombre obtenido por PTR
- **THEN** el nombre aparece marcado como aproximado

#### Scenario: Destino sin hostname
- **WHEN** un destino quedó `desconocido` porque el servidor rechazó el sondeo sin SNI
- **THEN** la fila ofrece abrir la prueba manual con ese destino precargado

### Requirement: Vista de conexiones con filtros
La GUI SHALL mostrar una tabla de todas las conexiones de la sesión con búsqueda por app, dominio o IP, y con filtros por veredicto: todos, solo sin PQC, solo protegidas y actualiza la app.

#### Scenario: Filtro sin PQC
- **WHEN** el usuario activa el filtro "solo sin PQC"
- **THEN** la tabla muestra solo las conexiones con veredicto `sin-pqc-proveedor`, `legacy` o `sin-cifrar`

#### Scenario: Búsqueda
- **WHEN** el usuario escribe "github" en el buscador
- **THEN** la tabla muestra solo las conexiones cuya app, nombre o IP contiene "github"

### Requirement: Prueba manual desde la GUI
La GUI SHALL permitir que el usuario introduzca `host[:puerto]`, ejecute un sondeo manual y vea el resultado detallado, y SHALL conservar el historial de pruebas de la sesión.

#### Scenario: Prueba exitosa
- **WHEN** el usuario prueba `cloudflare.com`
- **THEN** la GUI muestra la versión TLS, el grupo negociado, el certificado y el estado del servidor, y añade la prueba al historial

### Requirement: Ayuda integrada
La GUI SHALL incluir una sección de ayuda que explique: qué es *harvest now, decrypt later*, qué es la PQC híbrida, qué mide la herramienta y qué no (capacidad del servidor frente a negociación real, falta de soporte de QUIC, procesos sin acceso) y una leyenda de cada veredicto.

#### Scenario: Consulta de limitaciones
- **WHEN** el usuario abre la ayuda
- **THEN** se indica explícitamente que la herramienta no observa la negociación real ni el tráfico QUIC

### Requirement: Actualización en vivo
La GUI SHALL reflejar sin recargar las conexiones nuevas y los resultados de sondeo mediante eventos nativos en la app de escritorio (y SSE en modo `--web`). El backend MUST agrupar los cambios para emitir como máximo una actualización cada 500 ms.

#### Scenario: Nueva conexión
- **WHEN** una app abre una conexión nueva hacia un destino TLS
- **THEN** la conexión aparece en la GUI en la siguiente lectura sin recargar, primero como pendiente y después con su veredicto

#### Scenario: Reconexión en modo web
- **WHEN** en modo `--web` el canal SSE se interrumpe y luego se restablece
- **THEN** la GUI vuelve a pedir el estado completo y continúa actualizándose

### Requirement: Exportación
El sistema SHALL permitir exportar el inventario de la sesión en JSON (completo), CSV (una fila por conexión) y Markdown (un reporte legible con el resumen y las apps ordenadas por riesgo), usando un diálogo nativo de guardado en la app de escritorio y descarga HTTP en modo `--web`.

#### Scenario: Exportar CSV
- **WHEN** el usuario elige exportar en CSV
- **THEN** se guarda o descarga un archivo con una fila por conexión y columnas de app, PID, destino, protocolo, KEX o grupo, certificado, estado del servidor, capacidad del cliente y veredicto

#### Scenario: Exportar reporte
- **WHEN** el usuario elige exportar el reporte Markdown
- **THEN** se guarda o descarga un documento con las tarjetas de resumen, las apps ordenadas por riesgo con su acción recomendada y la sección de limitaciones

### Requirement: Tema claro y oscuro
La GUI SHALL usar tema claro u oscuro según la preferencia del sistema operativo.

#### Scenario: Sistema en modo oscuro
- **WHEN** el sistema operativo está en modo oscuro
- **THEN** la GUI se muestra con el tema oscuro
