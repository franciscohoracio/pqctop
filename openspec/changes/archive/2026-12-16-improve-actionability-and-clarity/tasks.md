# Tasks

## 1. Veredictos accionables (`internal/model`, `internal/store`)

- [x] 1.1 Añadir a `ClientCapability` los campos `runtime`, `runtime_version` y `runtime_min_version` (design D4) y conservarlos en `applyObservedClientLocked` y en la fusión de `SetClientCapability`. Verificar con un test de store en el que una app Go con handshakes observados mantiene su runtime.
- [x] 1.2 Adaptar el mensaje de `actualiza-app` al runtime y añadir la versión mínima al de `servidor-listo`. Verificar con tests de los escenarios «Binario Go antiguo», «App Electron antigua» y «Chrome en Linux» del spec `pqc-verdict`.
- [x] 1.3 Añadir `Finding` y `AppSummary.Findings` con recuento, destinos, responsable y acción (design D1). Verificar con tests de todos los escenarios de «Hallazgos por aplicación» y «Responsable de cada hallazgo», más uno que compruebe que el orden de los destinos es determinista.
- [x] 1.4 Componer `AppSummary.Action` desde los hallazgos y contar en `AppsToUpdate` toda app con algún `actualiza-app`. Verificar con tests de los tres escenarios de «Acción de la aplicación con alcance» y de «App por actualizar con un veredicto peor».
- [x] 1.5 Añadir la causa a cada conexión indeterminada, el recuento por causa al resumen y el siguiente paso a su acción (design D3). Verificar con tests de los escenarios de «Causa de un veredicto indeterminado» y «Siguiente paso», incluido que la suma por causa es igual a `indeterminate_connections`.
- [x] 1.6 Regenerar los golden de `internal/server/testdata` y documentar en el README los campos JSON nuevos y el nuevo criterio de `apps_to_update`. Verificar que el diff de los golden solo contiene los cambios esperados, y con un test que un nombre de host `[click](http://evil.example)` dentro de una acción sale escapado en el Markdown.

## 2. Capacidad del cliente (`internal/clientcap`, `data/apps.json`)

- [x] 2.1 Separar en los binarios Go la versión de la app (SO o módulo principal) de la del runtime. Verificar con tests de los dos escenarios Go de «Versión de la app separada de su runtime», de `(devel)` y de una pseudoversión, y con un test del CBOM en el que la app Go no declara la versión de Go.
- [x] 2.2 Informar la versión de las apps sin datos de PQC y los datos de la base de conocimiento cuando la versión no es legible, según el orden de design D5. Verificar con tests de «App fuera de la base de conocimiento» y «App conocida sin versión legible».
- [x] 2.3 Detectar Electron en macOS leyendo el `Info.plist` del framework en el bundle más externo (design D6). Verificar con bundles de prueba en directorios temporales para 43.8.9, 33.3.0, un proceso auxiliar y un plist ausente, y contrastando la versión con una app Electron instalada.
- [x] 2.4 Detectar Electron en Windows y Linux con el archivo `version` y `resources/`. Verificar con tests en directorios temporales (válido, sin `resources/`, contenido no numérico) y comprobando al menos una app real por sistema; anotar en el README qué sistemas lo soportan en la práctica.
- [x] 2.5 Añadir Brave y Opera a `data/apps.json`, y buscar fuentes para Vivaldi, Thunderbird y Chromium (design D7). Verificar con `go test ./internal/clientcap/...` y abriendo cada URL para confirmar que declara la versión mínima; las que no tengan fuente no se añaden.
- [x] 2.6 Documentar en el README la estimación de Electron, su confianza `media` y el cambio incompatible de `client.version` en apps Go. Verificar ejecutando `--json` en un equipo con una app Go y otra Electron y contrastando los campos con lo documentado.

## 3. Prueba aplicada a un destino (`internal/probe`, `internal/store`, `cmd/pqc-monitor`, `internal/server`)

- [x] 3.1 Añadir la fuente de nombre `usuario` entre `dns-observado` y `dns-cache`. Verificar con tests de precedencia del store que cubran los tres escenarios nuevos de `connection-discovery`.
- [x] 3.2 Añadir al scheduler el sondeo de un destino con nombre que no lee la caché y respeta las exclusiones (design D8). Verificar con un servidor TLS local que exige SNI: se conecta a la IP indicada, envía el SNI, ignora un resultado en caché y devuelve `excluido` si la IP está excluida.
- [x] 3.3 Añadir al store la aplicación conjunta de nombre y sondeo a un destino. Verificar con tests de «Destino resuelto con un nombre», «Prueba fallida» y «Conexión con un nombre mejor».
- [x] 3.4 Añadir al coordinador la validación, el mapa de nombres del usuario, su uso en `enrich` y el descarte de sondeos obsoletos (design D9). Verificar con tests de los escenarios de «Validación de la prueba asociada» y «Nombre del usuario en los sondeos siguientes», ejecutados con `-race`.
- [x] 3.5 Exponer la operación en `POST /api/probe` con `apply_to` y en `DesktopApp.ProbeDestination`. Verificar con tests HTTP: sin `apply_to` la respuesta no cambia, un destino ajeno devuelve error sin sondear, y sin token se rechaza.

## 4. Vista de apps y detalle (`web/static`)

- [x] 4.1 Mover a `state` la búsqueda, el filtro, el orden y los grupos desplegados, y restaurar foco y desplazamiento tras cada render (design D10). Verificar en `--web` con actualizaciones en curso los dos escenarios de «Actualización en vivo sin interrupciones».
- [x] 4.2 Añadir a Apps el buscador, los filtros, el orden por columna con `aria-sort` y la apertura del detalle con teclado. Verificar en `--web` los escenarios de «Búsqueda y filtros en Apps», «Orden por columna en Apps» y «Filas de apps operables con teclado», y con marcadores en `web/embed_test.go`.
- [x] 4.3 Mostrar en el detalle los hallazgos por responsable y los destinos agrupados por nombre, y ocultar la columna de acción con el detalle abierto. Verificar en `--web` los escenarios de «Hallazgos en el detalle de app» y «Destinos agrupados en el detalle», y que las filas no crecen en altura al abrir el detalle.
- [x] 4.4 Mostrar en el detalle el vencimiento del certificado, la fuente como enlace y el runtime separado de la versión. Verificar en `--web` los escenarios de «Vencimiento del certificado» y «Fuente de la capacidad como enlace», y en la app de escritorio que el enlace abre el navegador del sistema.

## 5. Resumen, conexiones, prueba y exportación (`web/static`)

- [x] 5.1 Convertir las tarjetas en botones que abren su vista filtrada, y añadir el desglose de indeterminadas y el filtro «Indeterminadas» con causa y siguiente paso. Verificar en `--web` que cada cifra coincide con las filas mostradas y los escenarios de «Desglose de indeterminadas».
- [x] 5.2 Añadir la línea de procedencia bajo las tarjetas. Verificar que sus cifras coinciden con la línea «Procedencia» del Markdown exportado en el mismo momento, con captura y sin ella.
- [x] 5.3 Asociar la prueba manual al destino de origen, con opción de cancelar y aviso del resultado. Verificar en `--web` y en escritorio los tres escenarios de «Resolver un destino desde la prueba manual».
- [x] 5.4 Sustituir los cinco botones de exportación por el menú «Exportar». Verificar que los cinco formatos se exportan en `--web` y en escritorio, que el menú funciona solo con teclado y que los marcadores `data-export` de `web/embed_test.go` siguen pasando.
- [x] 5.5 Actualizar la Ayuda (causas, responsables, criterio de apps por actualizar, nombre indicado por el usuario y Electron) y las capturas del README. Verificar con marcadores nuevos en `web/embed_test.go` y revisando que las capturas no muestren datos personales.

## 6. Verificación de integración

- [x] 6.1 Ejecutar `go vet ./...`, `go test -race ./...` y `openspec validate improve-actionability-and-clarity --strict`. Verificar que todo pasa.
- [x] 6.2 Recorrer la app de escritorio en una sesión real, en tema claro y oscuro y con la ventana estrecha: tarjeta → lista filtrada → detalle → prueba aplicada → exportación. Verificar que la conexión probada conserva su veredicto tras varias lecturas y que la consola no muestra errores de CSP.
