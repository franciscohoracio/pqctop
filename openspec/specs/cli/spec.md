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
Con `--json`, el CLI SHALL leer conexiones durante `--duration` (por defecto 0: una sola lectura) al intervalo configurado. Después MUST esperar a que terminen los sondeos (como máximo el timeout de sondeo más 2 s), imprimir el inventario en JSON por la salida estándar y terminar sin levantar la GUI. Con `--capture`, la captura MUST permanecer activa durante todo el periodo.

#### Scenario: Snapshot en JSON
- **WHEN** el usuario ejecuta `pqc-monitor --json`
- **THEN** se imprime un documento JSON con las conexiones, los resultados de sondeo, las capacidades de cliente, los veredictos con su evidencia y el estado de captura, y el proceso termina con código 0

#### Scenario: Observación durante un periodo
- **WHEN** el usuario ejecuta `pqc-monitor --json --capture --duration 60s`
- **THEN** la herramienta observa conexiones y handshakes durante 60 s y luego imprime el inventario acumulado

### Requirement: Subcomando de prueba de host
El CLI SHALL ofrecer `probe HOST[:PORT] [HOST[:PORT]...]`, que sondea cada host (por QUIC si se indica `--quic`), imprime los resultados en texto legible (o en JSON con `--json`) y termina sin levantar la GUI. El veredicto de cada sondeo MUST calcularse con cliente `desconocido`. El código de salida MUST ser distinto de cero si algún sondeo falla, y 3 si se cumple `--fail-on`.

#### Scenario: Prueba exitosa
- **WHEN** el usuario ejecuta `pqc-monitor probe cloudflare.com`
- **THEN** se imprimen la versión TLS, el grupo negociado, el certificado y el estado del servidor, y el código de salida es 0

#### Scenario: Prueba fallida
- **WHEN** el usuario ejecuta `pqc-monitor probe host-inexistente.invalid`
- **THEN** se imprime el error y el código de salida es distinto de cero

#### Scenario: Control de servidores propios en CI
- **WHEN** el usuario ejecuta `pqc-monitor probe --fail-on sin-pqc-proveedor,legacy api.example.com git.example.com:22` y el servidor SSH solo ofrece KEX clásico
- **THEN** se imprimen ambos resultados y el código de salida es 3

#### Scenario: Prueba QUIC
- **WHEN** el usuario ejecuta `pqc-monitor probe --quic cloudflare.com`
- **THEN** se imprime el resultado del sondeo QUIC con el grupo elegido por el servidor

### Requirement: Versión
El CLI SHALL imprimir con `--version` la versión de la herramienta, el commit y la versión de Go con la que se compiló.

#### Scenario: Consulta de versión
- **WHEN** el usuario ejecuta `pqc-monitor --version`
- **THEN** se imprimen la versión, el commit y la versión de Go, y el proceso termina con código 0

### Requirement: Código de salida por veredicto
Los modos `--json`, `--cbom` y `probe` SHALL aceptar `--fail-on`, una lista separada por comas de veredictos. Si alguna conexión o sondeo del resultado tiene uno de ellos, el proceso MUST emitir el resultado completo y terminar con código 3. Un veredicto desconocido en la lista MUST terminar con un error y un código distinto de 0 y de 3, sin ejecutar nada.

#### Scenario: Inventario con conexión sin cifrar
- **WHEN** el usuario ejecuta `pqc-monitor --json --fail-on sin-cifrar,legacy` y una conexión tiene veredicto `sin-cifrar`
- **THEN** se imprime el JSON completo y el código de salida es 3

#### Scenario: Inventario sin veredictos prohibidos
- **WHEN** el usuario ejecuta `pqc-monitor --json --fail-on sin-cifrar` y ninguna conexión es `sin-cifrar`
- **THEN** el código de salida es 0

#### Scenario: Veredicto inválido
- **WHEN** el usuario ejecuta `pqc-monitor --json --fail-on inseguro`
- **THEN** la herramienta termina sin leer conexiones, con un mensaje que identifica `inseguro` y un código distinto de 0 y de 3

### Requirement: CBOM por la salida estándar
Con `--cbom`, el CLI SHALL ejecutar el mismo ciclo que `--json`, imprimir el CBOM CycloneDX 1.6 por la salida estándar y terminar sin levantar la GUI. `--cbom` y `--json` MUST ser excluyentes.

#### Scenario: CBOM en CI
- **WHEN** el usuario ejecuta `pqc-monitor --cbom > inventario.cdx.json`
- **THEN** el archivo contiene un CBOM CycloneDX 1.6 válido y el código de salida es 0

#### Scenario: Modos combinados
- **WHEN** el usuario ejecuta `pqc-monitor --json --cbom`
- **THEN** la herramienta termina con un error que indica que los modos son excluyentes

### Requirement: Flags de captura, QUIC y CI
Además de los flags existentes, el CLI SHALL aceptar `--capture` (activar la captura pasiva), `--quic-ports` (lista de puertos QUIC, por defecto `443`), `--cbom`, `--fail-on` y `--duration` (duración no negativa). Un valor inválido en cualquiera de ellos MUST terminar la herramienta con un mensaje de error y código de salida distinto de cero.

#### Scenario: Puerto QUIC inválido
- **WHEN** el usuario ejecuta `--quic-ports 443,70000`
- **THEN** la herramienta termina con código distinto de cero y un mensaje que identifica `70000`

#### Scenario: Captura sin permiso desde el CLI
- **WHEN** el usuario ejecuta `pqc-monitor --json --capture` sin permiso de captura
- **THEN** la herramienta escribe en la salida de error el motivo y continúa en modo estimado, y el JSON indica el estado `no-disponible`

### Requirement: CBOM anónimo desde el CLI
El CLI SHALL aceptar `--anonymize` junto con `--cbom` para emitir el CBOM anonimizado por la salida estándar. Usar `--anonymize` sin `--cbom` MUST terminar con un mensaje de error y código de salida distinto de cero.

#### Scenario: CBOM anónimo en CI
- **WHEN** el usuario ejecuta `pqc-monitor --cbom --anonymize > inventario.cdx.json`
- **THEN** el archivo es un CBOM CycloneDX 1.6 válido sin el nombre del equipo ni el nombre del usuario, y el código de salida es 0

#### Scenario: Flag sin CBOM
- **WHEN** el usuario ejecuta `pqc-monitor --json --anonymize`
- **THEN** la herramienta termina con código distinto de cero y un mensaje que indica que `--anonymize` solo aplica a `--cbom`
