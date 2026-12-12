# Spec Delta

## ADDED Requirements

### Requirement: CSV sin inyección de fórmulas
La exportación CSV SHALL anteponer un apóstrofo (`'`) a toda celda cuyo primer carácter sea `=`, `+`, `-`, `@`, tabulador o retorno de carro, para que ninguna hoja de cálculo la interprete como fórmula. Las celdas que no empiecen por esos caracteres MUST escribirse sin cambios.

#### Scenario: Nombre de host malicioso
- **WHEN** un destino tiene el nombre `=HYPERLINK("http://evil.example","x")`
- **THEN** su celda `destino` empieza por `'=HYPERLINK(` y una hoja de cálculo la muestra como texto

#### Scenario: Valores normales
- **WHEN** una fila tiene app `Google Chrome`, destino `cloudflare.com:443` y grupo `X25519MLKEM768`
- **THEN** esas celdas se escriben tal cual, sin apóstrofo

### Requirement: Markdown sin enlaces ni HTML inyectados
El reporte Markdown SHALL escapar en los valores que vienen de la red o del sistema operativo (nombres de app y de host, banners, certificados, motivos) los caracteres que permiten crear enlaces, imágenes, código o HTML (`[`, `]`, `(`, `)`, `<`, `>`, `` ` ``, `!`, `*`, `_`, `|`) y reemplazar los saltos de línea por espacios.

#### Scenario: Nombre con sintaxis de enlace
- **WHEN** un destino tiene el nombre `[click](http://evil.example)`
- **THEN** el reporte muestra ese texto literal y no genera un enlace

### Requirement: Exportar CBOM anónimo desde la GUI
La GUI SHALL ofrecer, junto a la exportación CBOM, una opción «CBOM anónimo» que genere el CBOM con el nombre del equipo y el directorio personal de las rutas sustituidos, tanto en la app de escritorio (diálogo nativo) como en modo `--web` (descarga HTTP).

#### Scenario: Exportar CBOM anónimo en escritorio
- **WHEN** el usuario elige «CBOM anónimo» en la app de escritorio
- **THEN** se abre el diálogo nativo de guardado con un nombre de archivo `.cdx.json` y el archivo guardado no contiene el nombre del equipo ni el nombre del usuario

#### Scenario: Exportar CBOM anónimo en modo web
- **WHEN** el usuario elige «CBOM anónimo» en modo `--web`
- **THEN** el navegador descarga un `.cdx.json` anonimizado
