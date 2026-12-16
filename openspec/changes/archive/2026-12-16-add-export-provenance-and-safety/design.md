# Design

## Context

- **Estado de la captura.** El store guarda un `model.CaptureStatus` que pisan `SetCaptureStatus` (cada vez que el gestor de captura cambia de estado) y un getter en vivo para las métricas. No hay historial: el snapshot solo conoce el estado actual.
- **Datos por conexión.** Cada `model.Connection` ya lleva `Evidence`, `Probe` (con `ServerState`, `Error`, `ProbedAt`, `Pending`), `Observation` (con `ObservedAt`) y `Client` (con `Source`, `Confidence`). La procedencia se puede calcular a partir de esto sin cambiar cómo se sondea ni cómo se observa.
- **Exportaciones.** Todas salen de un `model.Snapshot` en `internal/server/export.go` y `cbom.go`. Hay golden tests en `internal/server/testdata` y el CBOM se valida en CI con `cyclonedx-cli`.
- **Dependencia de orden.** Las capabilities `cbom-export` y el requisito «Exportación» de `monitor-ui` vienen del cambio abierto `add-quic-passive-capture-cbom`. Este cambio solo añade requisitos, para no tener que reescribir los suyos.

## Goals / Non-Goals

**Goals:**
- Calcular la procedencia una sola vez, en el store, y que todos los formatos la lean del snapshot.
- Mantener la compatibilidad: JSON aditivo y columnas CSV existentes en la misma posición.
- Que el saneado del CSV y del Markdown se pueda probar sin depender de los datos de red.

**Non-Goals:**
- Distinguir resultados «servidos desde la caché». El scheduler reutiliza la caché en cada sondeo, así que casi todo vendría de caché tras el primer ciclo y la cifra no ayudaría a nadie. En su lugar se expone `sondeado_en` por conexión y el sondeo más antiguo de la sesión, que dicen lo útil: qué antigüedad tienen los datos.
- Cambiar la UI más allá del botón «CBOM anónimo».

## Decisions

### D1. Historial de captura en el store, no en el gestor de captura
El store registra los periodos en `SetCaptureStatus`, que ya recibe todas las transiciones:
- al pasar a `activa` abre un periodo con las interfaces;
- al pasar a otro estado lo cierra;
- `no-disponible` guarda el último motivo.

Como máximo se guardan 50 periodos y se descartan los más antiguos.
- *Alternativa:* guardarlo en `capture.Manager`. Se descarta porque el manager se reinicia por sesión de captura y no conoce el reloj del store; además, el snapshot ya se construye en el store.
- Las transiciones de `activa` a `activa` (por ejemplo, actualizaciones de métricas o del aviso de CPU) no abren periodos nuevos. Solo actualizan las interfaces si cambian.

### D2. Modelo `Provenance` en el snapshot
```
Snapshot.Provenance {
  Capture: { EverActive bool, ActiveSeconds int, Periods []{Start, End?, Interfaces}, LastUnavailableReason string }
  Evidence: { Observed int, Estimated int }
  Probes: { Probed, ByPort, NotAudited, Error, Pending int, OldestProbeAt time? }
}
```
- **Recuento de sondeos.** Se calcula al construir el snapshot, contando cada destino distinto (IP, puerto, transporte) una sola vez. Si varias conexiones al mismo destino tienen resultados distintos, se toma el de mayor prioridad: `error` > `pendiente` > `no-auditado` > `por-puerto` > `sondeado`, para no ocultar problemas.
- **`ActiveSeconds`.** Suma los periodos cerrados y, para el abierto, cuenta hasta `GeneratedAt`.
- **Alternativa descartada:** calcularlo en cada exportador. Duplicaría lógica y los formatos podrían discrepar.

### D3. Saneado como funciones puras en `internal/server`
- **CSV:** `csvSafe(cell)` antepone `'` si la celda empieza por `= + - @ \t \r` y se aplica a todas las celdas de texto. El PID y las fechas también pasan por la función, pero nunca empiezan por esos caracteres.
- **Markdown:** `escapeMD` se amplía para escapar con barra invertida `[ ] ( ) < > \` ! * _ |` y aplanar saltos de línea. Se aplica a todos los valores que no son literales del propio código.
- **Por qué `'` y no comillas.** Es la mitigación recomendada por OWASP para CSV y Excel y LibreOffice la muestran como texto. Contrapartida: el valor exportado cambia, y está documentado en la propuesta.

### D4. Validación de SAN en `internal/names`
Antes de aceptar un SAN o el CN en `FromCertificate`, se comprueba con un validador de nombres DNS (RFC 1123, con un comodín inicial opcional). Los nombres inválidos se saltan. Es la causa raíz de la inyección; el saneado de D3 queda como segunda barrera para nombres que lleguen por otras vías (por ejemplo, un SNI observado).

### D5. Anonimización como opción de `CBOMOptions`
- **Mecanismo.** Se añade `Anonymize bool`. Con ella:
  - el nombre del equipo pasa a ser `equipo-anonimo`;
  - las rutas se reescriben con una expresión que sustituye `^/Users/[^/]+`, `^/home/[^/]+` y `^[A-Za-z]:\\Users\\[^\\]+` por `~`;
  - se añade la propiedad `pqc-monitor:anonymized`.
- **Claves internas.** Los `bom-ref` derivados de las rutas se calculan **después** de anonimizar, para que el nombre del usuario tampoco aparezca en las referencias.
- **Formas de pedirla:** el CLI con `--anonymize` (que se rechaza sin `--cbom`), HTTP con `format=cbom&anonymize=1` y escritorio con `SaveExport("cbom-anon")`.
- **Alternativa descartada:** hash del nombre del equipo, que permitiría correlacionar exportaciones del mismo equipo. Se prefiere un literal fijo, porque compartir fuera de la organización es justo el caso de uso y un hash sigue siendo un identificador.

### D6. Formatos
- **Markdown.** Línea de procedencia como cita (`> **Procedencia:** …`) debajo de «Generado». La tabla «Destinos» va después de «Aplicaciones por riesgo», ordenada por el orden de riesgo de las apps y luego por destino.
- **CSV.** `fuente_cliente`, `confianza_cliente`, `sondeado_en` y `observado_en` se añaden al final. Las fechas van en RFC 3339 UTC.
- **CBOM.** Propiedades en `metadata.properties`, que CycloneDX 1.6 permite:
  - `pqc-monitor:capture-ever-active`
  - `pqc-monitor:capture-active-seconds`
  - `pqc-monitor:connections-observed`
  - `pqc-monitor:connections-estimated`
  - `pqc-monitor:destinations-probed`
  - `pqc-monitor:destinations-by-port`
  - `pqc-monitor:destinations-not-audited`
  - `pqc-monitor:destinations-error`
  - `pqc-monitor:destinations-pending`

## Risks / Trade-offs

- **[Riesgo]** Consumidores del CSV que comparen valores exactos verán `'` delante de algunos valores. → Mitigación: solo afecta a celdas que empiezan por `= + - @`, que en la práctica no aparecen en datos legítimos de esta herramienta. Se menciona en las notas de la versión.
- **[Riesgo]** La regla de prioridad de D2 puede hacer que un destino cuente como `error` aunque otra conexión al mismo destino tenga un sondeo correcto. → Es intencional: es más honesto señalar el problema. Queda documentado en el reporte.
- **[Riesgo]** La anonimización no cubre rutas fuera del directorio personal que contengan el nombre del usuario (por ejemplo, `/opt/ana/bin`). → Mitigación: se documenta el alcance. Si hace falta, más adelante se puede añadir una lista de sustituciones configurable.
- **[Contrapartida]** Hay que regenerar los golden de las cuatro exportaciones. → Se revisan a mano en el PR y el job de CI de CycloneDX valida también un golden anonimizado.

## Migration Plan

1. Archivar `add-quic-passive-capture-cbom` (tras cerrar sus tareas pendientes) antes de archivar este cambio.
2. Publicarlo como versión menor (los cambios del JSON son aditivos). En las notas de la versión se mencionan las columnas CSV nuevas y el prefijo `'`.
3. Rollback: revertir el commit. No hay datos persistidos ni migraciones.
