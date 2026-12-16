# Spec Delta

## ADDED Requirements

### Requirement: Hallazgos por aplicación
El sistema SHALL calcular para cada app una lista de hallazgos, uno por cada veredicto presente distinto de `protegida`, en el orden de severidad del veredicto agregado. Cada hallazgo MUST incluir el veredicto, cuántos destinos afecta, hasta tres nombres de destino distintos, cuántos nombres más hay, la acción recomendada y de quién depende resolverlo.

#### Scenario: App con destinos mixtos
- **WHEN** una app tiene 80 destinos `protegida`, 3 `sin-cifrar` y 2 `sin-pqc-proveedor`
- **THEN** tiene dos hallazgos: primero `sin-cifrar` con 3 destinos y después `sin-pqc-proveedor` con 2

#### Scenario: Más de tres destinos afectados
- **WHEN** un hallazgo afecta a 5 destinos con nombres distintos
- **THEN** incluye 3 nombres e indica que hay 2 más

#### Scenario: Destino sin nombre
- **WHEN** un destino afectado no tiene nombre de host
- **THEN** el hallazgo lo identifica con su IP

#### Scenario: App totalmente protegida
- **WHEN** todos los destinos de una app son `protegida`
- **THEN** su lista de hallazgos está vacía

### Requirement: Responsable de cada hallazgo
El sistema SHALL asignar a cada hallazgo un responsable: `usuario` para `actualiza-app`, `posible-downgrade` y `sin-cifrar`; `proveedor` para `sin-pqc-proveedor` y `legacy`; y `verificar` para `servidor-listo` e `indeterminado`.

#### Scenario: Actualización pendiente
- **WHEN** una app tiene un hallazgo `actualiza-app`
- **THEN** su responsable es `usuario`

#### Scenario: Servidor sin PQC
- **WHEN** una app tiene un hallazgo `sin-pqc-proveedor`
- **THEN** su responsable es `proveedor`

#### Scenario: Cliente desconocido
- **WHEN** una app tiene un hallazgo `servidor-listo`
- **THEN** su responsable es `verificar`

### Requirement: Acción de la aplicación con alcance
La acción recomendada de una app SHALL describir su peor veredicto indicando cuántos de sus destinos afecta y los nombres incluidos en el hallazgo. Si la app tiene además destinos `actualiza-app` y ese no es su peor veredicto, la acción MUST añadir el consejo de actualizarla. La interfaz y las exportaciones MUST usar el mismo texto.

#### Scenario: Pocos destinos afectados
- **WHEN** una app tiene 85 destinos y solo `a.example:80`, `b.example:80` y `c.example:80` están en `sin-cifrar`
- **THEN** su acción indica que el problema afecta a 3 de 85 destinos y los nombra

#### Scenario: Actualización oculta por un veredicto peor
- **WHEN** Google Chrome 120 tiene un destino `sin-cifrar` y cuatro `actualiza-app`
- **THEN** su peor veredicto es `sin-cifrar` y su acción incluye también actualizar a la versión 131 o superior

#### Scenario: App totalmente protegida
- **WHEN** todos los destinos de una app son `protegida`
- **THEN** su acción conserva el mensaje de protección probable o confirmada, sin recuento

### Requirement: Consejo según el runtime
Cuando la capacidad del cliente se estimó por su runtime (Go o Electron), el mensaje de `actualiza-app` SHALL pedir una versión de la app creada con la versión mínima de ese runtime. MUST NOT presentar una versión del runtime como si fuera una versión de la app.

#### Scenario: Binario Go antiguo
- **WHEN** `rclone` está compilado con Go 1.22 y su veredicto es `actualiza-app`
- **THEN** el mensaje pide una versión de `rclone` compilada con Go 1.24 o superior y no pide «la versión 1.24» de `rclone`

#### Scenario: App Electron antigua
- **WHEN** una app incluye Electron 30 y su veredicto es `actualiza-app`
- **THEN** el mensaje pide una versión de la app basada en Electron 34 o superior

### Requirement: Versión mínima al verificar el cliente
Cuando el veredicto sea `servidor-listo` y se conozca la versión mínima con PQC de la app, el mensaje SHALL indicarla para que el usuario pueda comprobarla.

#### Scenario: Chrome en Linux
- **WHEN** Chrome se reconoce en Linux sin versión legible y el servidor es `pqc`
- **THEN** el veredicto es `servidor-listo` y el mensaje indica comprobar que la versión sea 131 o superior

### Requirement: Causa de un veredicto indeterminado
El sistema SHALL asignar a cada conexión `indeterminado` una única causa, la primera que se cumpla: `pendiente` (aún sin resultado de sondeo), `excluido`, `no-auditado`, `falta-nombre` (el servidor rechazó el sondeo sin SNI) o `error` (cualquier otro fallo). El resumen MUST contar las conexiones por causa, y la suma MUST ser igual al total de indeterminadas.

#### Scenario: Rechazo sin SNI
- **WHEN** el servidor rechaza el sondeo porque no se envió SNI
- **THEN** la causa es `falta-nombre`, no `error`

#### Scenario: Recuento por causa
- **WHEN** hay 6 conexiones `indeterminado`: 3 en puertos no auditados, 2 sin nombre y 1 con timeout
- **THEN** el resumen indica 3 `no-auditado`, 2 `falta-nombre` y 1 `error`

#### Scenario: Conexión con veredicto
- **WHEN** una conexión tiene un veredicto distinto de `indeterminado`
- **THEN** no lleva causa

### Requirement: Siguiente paso de un veredicto indeterminado
La acción de una conexión `indeterminado` SHALL conservar el motivo e indicar un siguiente paso según su causa: esperar el sondeo, indicar el nombre del servicio, esperar el reintento automático o probar con un nombre, probar el puerto manualmente, o revisar las exclusiones configuradas.

#### Scenario: Puerto no auditado
- **WHEN** una conexión va al puerto 9000
- **THEN** su acción indica que el puerto 9000 no se audita y que puede comprobarse con la prueba manual

#### Scenario: Destino excluido
- **WHEN** un destino está excluido por la configuración
- **THEN** su acción indica que la exclusión la puso la configuración y no propone sondearlo
