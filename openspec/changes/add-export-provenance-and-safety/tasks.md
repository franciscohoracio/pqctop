# Tasks

## 1. Modelo y cálculo de procedencia (`internal/model`, `internal/store`)

- [x] 1.1 Añadir a `model` los tipos `Provenance`, `CaptureHistory` (`EverActive`, `ActiveSeconds`, `Periods` con `Start`, `End` e `Interfaces`, `LastUnavailableReason`), `EvidenceCounts` y `ProbeCounts` (`Probed`, `ByPort`, `NotAudited`, `Error`, `Pending`, `OldestProbeAt`), y el campo `Snapshot.Provenance` con JSON `provenance` (design D2). Verificar con el test de ida y vuelta JSON de `model` y comprobando que `capture` no cambia.
- [x] 1.2 Registrar los periodos de captura en `Store.SetCaptureStatus`, como describe design D1:
  - al pasar a `activa` se abre un periodo; las actualizaciones `activa`→`activa` solo cambian las interfaces;
  - al pasar a otro estado se cierra el periodo;
  - con `no-disponible` se guarda el motivo;
  - se conservan como máximo 50 periodos.

  Verificar con tests de store con reloj falso para tres casos: activar 10:00 → desactivar 10:12 → snapshot a las 10:15; nunca activada; y no disponible con motivo.
- [x] 1.3 Calcular `Provenance` en `Store.Snapshot` de dos partes:
  - recuento observada y estimada, que debe sumar el total de conexiones;
  - destinos distintos por resultado de sondeo, con la prioridad `error` > `pendiente` > `no-auditado` > `por-puerto` > `sondeado`, más el sondeo más antiguo.

  `ActiveSeconds` cuenta el periodo abierto hasta `GeneratedAt`. Verificar con un test de store que cubre los escenarios «Sesión mixta», «Destinos con distintos resultados» y «Mismo destino en varias conexiones» del spec `export-provenance`.

## 2. Nombres de certificado validados (`internal/names`)

- [x] 2.1 Añadir un validador de nombres DNS (RFC 1123, comodín inicial opcional, etiquetas de 1 a 63 caracteres, total de hasta 253) y usarlo en `FromCertificate` para saltar los SAN y el CN inválidos (design D4). Verificar con tests de tabla para estos casos: `=HYPERLINK(...)` seguido de `edge.example.com` (usa el segundo), un certificado sin nombres válidos (solo IP), `*.example.com` válido y `-bad.example.com` inválido.

## 3. Saneado de exportaciones (`internal/server/export.go`)

- [x] 3.1 Implementar `csvSafe` y aplicarlo a todas las celdas del CSV (design D3). Verificar con tests de tabla que `=`, `+`, `-`, `@`, tabulador y retorno de carro reciben `'` delante y que `Google Chrome`, `cloudflare.com:443` y `X25519MLKEM768` no cambian. Añadir además una fila con un destino `=HYPERLINK(...)` en el golden CSV.
- [x] 3.2 Ampliar `escapeMD` para escapar `[ ] ( ) < > \` ! * _ |` y aplanar saltos de línea, y aplicarla a todos los valores con origen en la red o en el sistema operativo. Verificar con un test en el que el nombre `[click](http://evil.example)` sale como texto literal sin generar enlace.

## 4. Procedencia en los formatos (`internal/server`)

- [x] 4.1 JSON: comprobar que la exportación y `--json` incluyen `provenance` sin cambiar `capture`. Verificar regenerando `export.json.golden` y revisando el diff: solo se añade el bloque `provenance`.
- [x] 4.2 Markdown: añadir debajo de «Generado» la línea `> **Procedencia:** …` en sus dos variantes (con captura: duración total, interfaces, observadas/estimadas y sondeos; sin captura) y la sección «Destinos» con app, destino, transporte, protocolo, grupo o KEX, evidencia y veredicto, ordenada por el riesgo de la app y luego por destino (design D6). Verificar regenerando `export.md.golden` y con un test para cada escenario de Markdown del spec.
- [x] 4.3 CSV: añadir al final las columnas `fuente_cliente`, `confianza_cliente`, `sondeado_en` y `observado_en`, con fechas RFC 3339 UTC o vacías. Verificar regenerando `export.csv.golden` y con un test que comprueba que la columna 11 sigue siendo `evidencia`.
- [x] 4.4 CBOM: añadir en `metadata.properties` las propiedades `pqc-monitor:*` de procedencia de design D6. Verificar regenerando `export.cdx.json.golden`, con un test del escenario «CBOM de una sesión sin captura» y con el job de CI que valida con `cyclonedx-cli`.

## 5. CBOM anónimo (`internal/server/cbom.go`, CLI, HTTP, escritorio, UI)

- [x] 5.1 Añadir `CBOMOptions.Anonymize` (design D5):
  - el componente raíz pasa a llamarse `equipo-anonimo`;
  - en las rutas, `/Users/<u>`, `/home/<u>` y `C:\Users\<u>` se sustituyen por `~`;
  - los `bom-ref` se calculan después de anonimizar;
  - se añade `pqc-monitor:anonymized`.

  Verificar con tests de los cuatro escenarios del spec `cbom-export`, con un golden `export.anon.cdx.json.golden` en el que no aparezcan el usuario ni el nombre del equipo, y añadiendo ese golden a la validación con `cyclonedx-cli` del CI.
- [x] 5.2 Añadir el flag `--anonymize`, válido solo con `--cbom` (error y código distinto de cero en otro caso), y documentarlo en la tabla de flags del README. Verificar con tests de `main` para `--cbom --anonymize` (sin nombre del equipo) y `--json --anonymize` (error).
- [x] 5.3 Aceptar `format=cbom&anonymize=1` en `GET /api/export` y el formato `cbom-anon` en `DesktopApp.SaveExport`, con nombre de archivo `.cdx.json`. Verificar con un test de servidor que descarga el CBOM anónimo y con un test de escritorio del formato nuevo.
- [x] 5.4 Añadir la opción «CBOM anónimo» junto al botón CBOM de la UI, en escritorio y en `--web`. Verificar con `web/embed_test.go` (marcador de la opción) y abriendo la app en modo `--web` para descargar el archivo.

## 6. Documentación y verificación final

- [x] 6.1 Actualizar el README: procedencia en las exportaciones, columnas CSV nuevas y prefijo `'`, y CBOM anónimo. Verificar revisando que los ejemplos del README coinciden con los golden regenerados.
- [x] 6.2 Ejecutar `openspec validate add-export-provenance-and-safety --strict`, `go vet ./...` y `go test -race ./...`. Verificar que todo pasa en verde en la matriz de CI.

## Workflow follow-up

- Archivar `add-quic-passive-capture-cbom` antes de archivar este cambio, porque `cbom-export` y el requisito «Exportación» de `monitor-ui` dependen de él.
