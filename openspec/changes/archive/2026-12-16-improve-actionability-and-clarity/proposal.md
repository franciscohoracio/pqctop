# Proposal

## Why

pqc-monitor ya reúne los datos para responder «¿qué hago?» y «¿por qué no se sabe?», pero los resume de forma que el usuario no puede actuar o los descarta antes de mostrarlos:

- **La acción no es concreta.** Una app con 82 destinos protegidos y 3 sin cifrar muestra solo «Conexión en texto claro sin cifrado», sin decir cuántos ni cuáles.
- **«Apps por actualizar» cuenta de menos.** Solo suma las apps cuyo *peor* veredicto es `actualiza-app`. Si la app tiene además una conexión al puerto 80, no se cuenta ni se aconseja actualizarla.
- **Un consejo es incorrecto.** En binarios Go, la versión del compilador se guarda como versión de la app, y el mensaje puede pedir «Actualiza rclone a la versión 1.24 o superior». El CBOM también declara esa versión como la de la app.
- **Hay demasiados «desconocido».** La versión leída se descarta si la app no está en la base de conocimiento, que tiene 5 entradas, y no se reconocen las apps Electron.
- **La prueba manual no resuelve nada.** El usuario indica el nombre que faltaba y ve el resultado, pero la conexión sigue `indeterminado`.
- **Lo indeterminado no se explica**, y llegar a los destinos problemáticos exige recorrer listas largas a mano.

## What Changes

1. **Acción concreta**
   - La acción de cada app indica cuántos destinos afecta y cuáles, y añade el consejo de actualizar aunque no sea el peor veredicto.
   - Cada hallazgo indica de quién depende: `usuario`, `proveedor` o `verificar`.
   - «Apps por actualizar» cuenta toda app con al menos un destino `actualiza-app`.
2. **Menos «desconocido»**
   - La versión de la app se muestra aunque no haya datos de PQC.
   - La versión de la app se separa de la de su runtime (Go o Electron), y los consejos usan la que corresponde.
   - Las apps Electron se estiman por la versión de Electron incluida, con confianza `media`.
   - La base de conocimiento gana Brave y Opera, y otras apps solo si tienen una fuente verificable.
3. **Prueba manual aplicada a la conexión**
   - Al probar un destino de la sesión con un nombre, el resultado y el nombre se aplican a ese destino, con la nueva fuente `usuario`.
4. **Indeterminadas explicadas**
   - Cada conexión `indeterminado` lleva una causa y un siguiente paso.
   - La tarjeta de cobertura muestra el desglose y Conexiones gana el filtro «Indeterminadas».
5. **Navegación**
   - Tarjetas que abren la lista ya filtrada.
   - Buscador, filtros y orden por columna en Apps.
   - Destinos agrupados por nombre en el detalle, con los problemáticos primero.
   - Un botón «Exportar» con menú en lugar de cinco botones.
   - La actualización en vivo no interrumpe lo que el usuario está haciendo.
6. **Datos que ya existen, a la vista**
   - Vencimiento del certificado en el detalle.
   - Fuente de la capacidad como enlace.
   - Línea de procedencia de la sesión.

**Compatibilidad del JSON.** Los campos nuevos son aditivos, pero cambian dos significados existentes:
- **BREAKING:** en binarios Go, `client.version` y `client.min_version` dejan de contener versiones de Go. Pasan a `client.runtime_version` y `client.runtime_min_version`.
- `summary.apps_to_update` puede ser mayor que antes con los mismos datos.

**Fuera de alcance:**
- Historial entre sesiones, notificaciones, puntuaciones y bloqueo de conexiones.
- Sondear puertos hoy no auditados, o aplicar a la sesión una prueba manual sobre ellos.
- Detectar la versión de apps en Linux más allá de lo actual.
- Flags nuevos de CLI y columnas nuevas en el CSV.

## Capabilities

### New Capabilities

Ninguna.

### Modified Capabilities
- `pqc-verdict`: acción con recuento y destinos, hallazgos por app con responsable, consejo según runtime y causa de los veredictos indeterminados.
- `client-capability`: versión sin datos de PQC, versión de app separada de la de runtime, detección de Electron y apps conocidas sin versión legible.
- `connection-discovery`: fuente de nombre `usuario` y su precedencia.
- `server-probing`: prueba manual aplicada a un destino de la sesión.
- `monitor-ui`: tarjetas, vista de apps, detalle, filtros, menú de exportación, procedencia y estabilidad durante la actualización en vivo.

## Impact

- **Código:**
  - `internal/model`: hallazgos, causa, campos de runtime, acciones y resumen.
  - `internal/clientcap` y `data/apps.json`: detección y entradas nuevas.
  - `internal/probe`, `internal/store` y `cmd/pqc-monitor`: prueba aplicada a un destino y nombre de usuario en los sondeos siguientes.
  - `internal/server`: `POST /api/probe` acepta un destino opcional, y las exportaciones heredan las acciones nuevas.
  - `web/static`: la mayor parte del cambio visible.
- **Formatos:** hay que regenerar los golden de `internal/server/testdata`. CSV y CBOM no cambian de estructura; el CBOM corrige la versión de las apps Go.
- **Dependencias:** ninguna nueva.
- **Privacidad:** sin cambios. Nada se guarda en disco y la prueba aplicada solo contacta destinos que ya están en la sesión.
