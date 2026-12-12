# Proposal

## Why

En la vista principal de aplicaciones (`Aplicaciones ordenadas por riesgo`), mostrar la ruta completa del ejecutable directamente dentro de la columna **Aplicación** provoca que rutas largas sin espacios —especialmente bundles XPC y Cryptex de macOS como `/System/Volumes/Preboot/Cryptexes/...`— estiren esa columna más allá del ancho de la pantalla, oculten las demás columnas (versión, capacidad, destinos, distribución, veredicto y acción) y deformen verticalmente las filas. Además, los procesos internos del sistema operativo (`trustd`, `com.apple.WebKit.Networking`, `svchost.exe`, `systemd-*`, etc.) se mezclan al inicio de la tabla con las aplicaciones que el usuario realmente usa y puede actualizar, dificultando el escaneo rápido del riesgo.

## What Changes

- Mostrar en la columna **Aplicación** únicamente un **icono universal** y el **nombre de la aplicación** (truncado con puntos suspensivos cuando sea largo), eliminando la ruta completa del ejecutable de la fila de la tabla para garantizar que todas las columnas permanezcan visibles y alineadas.
- Incorporar un sistema de **iconos SVG universales multiplataforma** (válido de forma uniforme en macOS, Windows y Linux, sin dependencias nativas ni incumplir la CSP `default-src 'self'`) con tres niveles: apps conocidas, categoría automática (navegador, CLI/terminal, sistema) y monograma determinístico por iniciales.
- Clasificar de forma multiplataforma las aplicaciones frente a los **componentes del sistema operativo** (`is_system` en el resumen de apps), preservando herramientas interactivas de usuario como OpenSSH, Safari, `curl` o `git` como aplicaciones.
- Separar visualmente la tabla de aplicaciones en dos bloques ordenados por riesgo: **Aplicaciones** arriba y **Componentes del sistema** abajo bajo una cabecera divisoria colapsable, distinguiendo estos últimos con una etiqueta discreta `Sistema` y su icono correspondiente.
- Enriquecer el **panel lateral de detalle** al hacer clic en una fila para presentar de forma legible la ficha técnica de la aplicación (tipo/etiqueta de sistema, versión, fuente de capacidad y ruta completa del ejecutable con botón para copiarla) por encima de la lista de destinos.

## Capabilities

### New Capabilities

<!-- Sin capacidades nuevas; el cambio refina la presentación y agrupación de la vista principal de aplicaciones. -->

### Modified Capabilities

- `monitor-ui`: Actualiza los requisitos de la vista por aplicación para mostrar icono universal + nombre sin la ruta en la tabla, separar los componentes del sistema en un bloque inferior colapsable distinguido visualmente y exponer la ruta completa con acción de copiado dentro del detalle de la aplicación.

## Impact

- **Modelo (`internal/model`):** Nuevo campo opcional `IsSystem bool` (`json:"is_system,omitempty"`) en `AppSummary` y clasificador multiplataforma puro en Go (`darwin`/macOS, Windows y Linux) con pruebas unitarias; sin cambios disruptivos en el orden base de `AggregateApps` ni en las métricas de `Summary`.
- **Interfaz web embebida (`web/static/index.html`, `web/static/styles.css`, `web/static/app.js`):** Renderizado de iconos SVG vía DOM (compatible con CSP `default-src 'self'`), truncado y ancho controlado de la columna de aplicación, bloque colapsable de componentes del sistema y ficha de detalle con ruta completa y botón de copiado.
- **Pruebas (`web/embed_test.go`, `internal/model/*_test.go`):** Verificación de cumplimiento de CSP, cobertura de la clasificación multiplataforma de componentes del sistema y preservación de pruebas existentes.
- **Dependencias:** Ninguna dependencia externa nueva; 100 % compatible con `embed.FS`, modo escritorio Wails y modo `--web`.
