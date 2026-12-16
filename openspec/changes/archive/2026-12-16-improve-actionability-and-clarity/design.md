# Design

## Context

Ver la motivación en proposal.md. Lo que condiciona el diseño:

- **El snapshot es la única fuente.** GUI, SSE, `--json` y exportaciones leen el mismo `model.Snapshot`. Los agregados se calculan en `AggregateApps` y `ComputeSummary`.
- **La GUI no tiene pruebas de comportamiento.** Es JS sin build, y `web/embed_test.go` solo comprueba que existan ciertos textos. La lógica que deba probarse tiene que estar en Go.
- **Los sondeos se repiten.** En cada lectura, `coordinator.enrich` vuelve a resolver y sondear los destinos activos y sobrescribe el sondeo de todas las conexiones al mismo `IP:puerto`. Un resultado manual guardado sin más se perdería en la siguiente lectura (2 s por defecto).
- **La caché de sondeos usa el nombre, no la IP.** La clave es `host:puerto` más transporte.
- **La GUI reconstruye las tablas** con cada snapshot, por lo que se pierden el foco y cualquier estado que viva solo en el DOM.

## Goals / Non-Goals

**Goals:**
- Calcular hallazgos, causas y textos una sola vez, en `internal/model`.
- Que una prueba aplicada sobreviva a los sondeos periódicos sin debilitar la precedencia de los nombres observados.
- Mantener el DOM compatible con la CSP actual, sin frameworks ni estilos en línea.

**Non-Goals:**
- Cambiar los veredictos, su severidad o las reglas de `Decide`.
- Cambiar la clave de la caché de sondeos.
- Reescribir la GUI con actualización incremental del DOM.

## Decisions

### D1. Hallazgos en `AppSummary`, acción compuesta en Go
```
AppSummary.Findings []Finding {
  verdict, count, owner ("usuario"|"proveedor"|"verificar"),
  destinations []string (máx. 3), more_destinations int, action string
}
Connection.IndeterminateCause string
Summary.IndeterminateByCause map[causa]int
```
- `AggregateApps` ya recorre las conexiones por app, así que agrupa ahí los destinos por veredicto. Los ejemplos son `nombre:puerto` o `IP:puerto`, sin duplicados y en orden alfabético para que la salida sea determinista.
- `AppSummary.Action` se compone desde el primer hallazgo: `3 de 85 destinos (a:80, b:80, c:80): <acción>`. Si hay un hallazgo `actualiza-app` que no es el primero, se añade `Además: <acción>`.
- `AppsToUpdate` cuenta las apps con `VerdictCounts[actualiza-app] > 0`.
- *Alternativa descartada:* componer los textos en JS. El reporte Markdown y el JSON mostrarían otra cosa, y no se podría probar.

### D2. `sin-cifrar` es responsabilidad del usuario
Se clasifica por puerto y no siempre se puede corregir (por ejemplo, una redirección HTTP). Aun así, el usuario es quien puede revisar la configuración de la app o usar la URL `https`. El texto actual ya dice «si está disponible» y se conserva.

### D3. Causa derivada en una función pura
`IndeterminateCauseOf(probe)` evalúa en este orden: sin sondeo o `Pending` → `pendiente`; `excluido`; `no-auditado`; `SNIRequired` → `falta-nombre`; resto → `error`. `recalculateLocked` la asigna solo si el veredicto es `indeterminado`.
- `SNIRequired` solo se marca hoy en TLS sobre TCP. Un rechazo QUIC sin SNI queda como `error`. No se pierde la salida, porque la prueba manual también se ofrece para `error` sin nombre de confianza alta.
- Cuenta conexiones, mientras que `provenance.probes` cuenta destinos distintos. Son cifras diferentes a propósito, y la GUI rotula cada una con su unidad.

### D4. Campos de runtime en `ClientCapability`
Se añaden `runtime`, `runtime_version` y `runtime_min_version`. `Version` y `MinVersion` quedan reservados para la app.
- **Go:** `runtime="Go"`. La versión de la app sale de la detección del SO y, si no hay, de `info.Main.Version`, descartando `(devel)` y las pseudoversiones.
- **CBOM y exportaciones** siguen leyendo `Client.Version`, así que se corrigen sin tocar su código.
- **Capacidad observada:** `applyObservedClientLocked` y la fusión de `SetClientCapability` deben conservar también estos campos.
- *Alternativa descartada:* añadir `app_version` y dejar `version` como está. Evitaría el cambio incompatible, pero perpetuaría el error en el CBOM y en la GUI.

### D5. Orden de detección del cliente
1. OpenSSH.
2. Base de conocimiento con versión legible.
3. Go.
4. Electron.
5. Base de conocimiento sin versión: `desconocido` con nombre, versión mínima y fuente.
6. Solo versión: `desconocido` con versión.

### D6. Electron: umbral 34 y lectura de archivos
- **Umbral.** Chrome activa X25519MLKEM768 por defecto desde la versión 131, según la entrada existente de la base de conocimiento. [Electron 33](https://www.electronjs.org/blog/electron-33-0) usa Chromium 130 y [Electron 34](https://www.electronjs.org/blog/electron-34-0) usa Chromium 132, así que 34 es la primera versión mayor que cumple.
- **macOS.** Se lee `CFBundleVersion` de `Contents/Frameworks/Electron Framework.framework/Versions/A/Resources/Info.plist` en el bundle más externo. Se comprobó en un Mac con 9 apps Electron instaladas: las 9 devolvieron su versión (de 39.2.3 a 45.7.0).
- **Windows y Linux.** Se lee el archivo `version` junto al ejecutable, solo si también existe `resources/app.asar` o `resources/app`. Los empaquetadores pueden eliminar ese archivo; en ese caso la capacidad queda en `desconocido`.
- **Confianza `media`.** El código Node del proceso principal de Electron puede usar una pila TLS distinta de la de Chromium, y la app puede desactivar el grupo.
- *Alternativa descartada:* buscar la cadena `Electron/x.y.z` en el binario. Obliga a leer más de 100 MB por app.

### D7. Entradas nuevas de la base de conocimiento
Brave (1.73.86) y Opera (116), ambas sobre Chromium 131, con la [tabla de soporte de Cloudflare](https://developers.cloudflare.com/ssl/post-quantum-cryptography/pqc-support/) o, mejor, una nota del propio fabricante. Otras candidatas, como Vivaldi o Thunderbird, entran solo si se localiza una fuente que declare la versión: la búsqueda hecha para esta propuesta no encontró ninguna. Una entrada dudosa es peor que un «desconocido».

### D8. Prueba aplicada a un destino
- **Entrada.**
  - HTTP: `POST /api/probe` acepta `apply_to: {ip, port, transport}`. Sin él, la respuesta no cambia. Con él, añade `applied` y `apply_reason`.
  - Escritorio: método nuevo `ProbeDestination(ip, port, transport, hostname)`.
  - Ambos llaman al mismo método del coordinador.
- **Validación.** El destino debe existir en el store y el nombre debe pasar `names.IsValidDNSName` y no ser una IP. Así la API no se convierte en un escáner de IPs arbitrarias con SNI elegido.
- **Sondeo.** Método nuevo del scheduler que no lee la caché pero sí guarda en ella, y que respeta exclusiones, concurrencia y timeout. Se conecta a la IP de la conexión, no a la que resuelva el nombre. `ProbeFresh` no sirve tal cual, porque reutiliza la caché si el SNI coincide.
- **Aplicación.** Solo si el servidor queda en `pqc`, `clasico` o `legacy`. El store cambia nombre y sondeo en una sola operación, únicamente en las conexiones donde `usuario` gana por precedencia.
- **Confianza.** `alta` si `Certificate.Valid` (ya se verifica contra el SNI enviado) y `aproximada` en otro caso.

### D9. El nombre del usuario persiste en el coordinador
Un mapa en memoria `destino → nombre`, por IP, puerto y transporte:
- `enrich` elige el SNI en este orden: SNI observado, DNS observado, usuario y resto.
- Las conexiones nuevas a ese destino reciben el nombre al enriquecerse.
- El resultado de un sondeo lanzado por `enrich` se descarta si, al terminar, el destino ya tiene un nombre de usuario vigente distinto del SNI usado. Hace falta porque las conexiones inactivas no se vuelven a sondear y el error quedaría fijo.
- *Alternativa descartada:* guardarlo en `names.Resolver`, que indexa solo por IP. Una IP compartida puede servir nombres distintos en cada puerto.

### D10. Estado de la GUI fuera del DOM
- Búsqueda, filtro, orden, grupos desplegados y menú abierto viven en `state`. Cada render parte de ahí.
- Antes de reconstruir se guardan el `data-key` del elemento con foco y el desplazamiento, y se restauran después.
- Las tarjetas pasan a ser `<button>` y el nombre de la app contiene el botón que abre el detalle con `aria-expanded`. La fila entera sigue siendo pulsable con ratón.
- Con el detalle abierto se oculta la columna de acción, porque el panel ya la muestra y el texto nuevo es más largo.
- *Alternativa descartada:* actualizar el DOM por diferencias. Es más código del que justifica este volumen de filas.

### D11. Agrupación por nombre exacto
Los destinos se agrupan por nombre completo, no por dominio registrable. Agrupar `a.example.co.uk` correctamente exige la Public Suffix List, una dependencia nueva que además caduca.

## Risks / Trade-offs

- [Scripts que leían `client.version` en apps Go] → Se documenta como cambio incompatible en el README, igual que se hizo en v0.2.0.
- [«Apps por actualizar» sube sin que cambie el equipo] → La Ayuda explica el criterio.
- [El usuario aplica un nombre equivocado] → La fuente `usuario` queda visible, la confianza solo es alta con certificado válido, y un SNI o DNS observado lo reemplaza.
- [Electron estimado como `soporta` cuando la conexión sale de Node] → Confianza `media` con la marca `≈`, veredicto «probable», y la captura prevalece si observa lo contrario.
- [Detección de Electron en Windows y Linux poco efectiva] → Falla hacia `desconocido`, el comportamiento actual. Se comprueba con apps reales en la tarea 2.4.
- [Nombres remotos dentro de las acciones] → La GUI usa `textContent` y Markdown ya pasa la acción por `escapeMD`. Se añade una prueba con un nombre malicioso.
- [Regresiones visuales sin pruebas de JS] → Lógica en Go y verificación manual por escenario, en claro, oscuro y con teclado.
