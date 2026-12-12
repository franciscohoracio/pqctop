# cli Specification

## Purpose

Configurar la herramienta desde la línea de comandos y ofrecer modos sin interfaz para obtener un inventario o probar un host desde scripts.

## Requirements

### Requirement: Flags de configuración
El CLI SHALL aceptar estos flags: `--web` (usar servidor HTTP local en lugar de la ventana nativa), `--port`, `--no-browser`, `--interval`, `--no-private`, `--no-ssh`, `--exclude` (lista de hosts o CIDR separada por comas) y `--apps-db` (ruta a una base de conocimiento adicional). Un valor inválido MUST terminar la herramienta con un mensaje de error y código de salida distinto de cero.

#### Scenario: CIDR inválido
- **WHEN** el usuario ejecuta `--exclude 10.0.0.0/99`
- **THEN** la herramienta termina con código distinto de cero y un mensaje que identifica el valor inválido

#### Scenario: Base de conocimiento inválida
- **WHEN** el archivo indicado en `--apps-db` no es JSON válido
- **THEN** la herramienta termina con código distinto de cero e indica el archivo y el error de formato

### Requirement: Modo snapshot sin GUI
Con `--json`, el CLI SHALL ejecutar una lectura de conexiones, esperar a que terminen los sondeos (como máximo el timeout de sondeo más 2 s), imprimir el inventario en JSON por la salida estándar y terminar sin levantar la GUI.

#### Scenario: Snapshot en JSON
- **WHEN** el usuario ejecuta `pqc-monitor --json`
- **THEN** se imprime un documento JSON con las conexiones, los resultados de sondeo, las capacidades de cliente y los veredictos, y el proceso termina con código 0

### Requirement: Subcomando de prueba de host
El CLI SHALL ofrecer `probe HOST[:PORT]`, que ejecuta un sondeo manual, imprime el resultado en texto legible (o en JSON con `--json`) y termina sin levantar la GUI. El código de salida MUST ser distinto de cero si el sondeo falla.

#### Scenario: Prueba exitosa
- **WHEN** el usuario ejecuta `pqc-monitor probe cloudflare.com`
- **THEN** se imprimen la versión TLS, el grupo negociado, el certificado y el estado del servidor, y el código de salida es 0

#### Scenario: Prueba fallida
- **WHEN** el usuario ejecuta `pqc-monitor probe host-inexistente.invalid`
- **THEN** se imprime el error y el código de salida es distinto de cero

### Requirement: Versión
El CLI SHALL imprimir con `--version` la versión de la herramienta, el commit y la versión de Go con la que se compiló.

#### Scenario: Consulta de versión
- **WHEN** el usuario ejecuta `pqc-monitor --version`
- **THEN** se imprimen la versión, el commit y la versión de Go, y el proceso termina con código 0
