# Spec Delta

## ADDED Requirements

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

## MODIFIED Requirements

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
