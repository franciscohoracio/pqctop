# Spec Delta

## ADDED Requirements

### Requirement: Versión sin datos de PQC
Cuando se pueda leer la versión de una app pero no exista información para estimar su capacidad, el sistema SHALL informar la versión y mantener la capacidad en `desconocido` con la fuente "sin datos".

#### Scenario: App fuera de la base de conocimiento
- **WHEN** en macOS se detecta una app nativa en versión 4.2.1 sin entrada en la base de conocimiento
- **THEN** su versión es 4.2.1 y su capacidad es `desconocido`

### Requirement: App conocida sin versión legible
Cuando una app coincida con la base de conocimiento, su versión no pueda leerse y ninguna otra detección aplique, el sistema SHALL mantener la capacidad en `desconocido` e incluir el nombre de la app, la versión mínima con PQC y la URL de la fuente.

#### Scenario: Chrome en Linux
- **WHEN** en Linux se detecta `google-chrome` sin versión legible
- **THEN** la capacidad es `desconocido`, la app se llama Google Chrome y la versión mínima informada es 131

### Requirement: Versión de la app separada de su runtime
Cuando la capacidad se estime por el runtime de la app (Go o Electron), el sistema SHALL registrar el nombre, la versión y la versión mínima del runtime en campos distintos de la versión y la versión mínima de la app. Si la versión de la app no se conoce, MUST quedar vacía.

#### Scenario: Binario Go sin versión de app
- **WHEN** un binario compilado con Go 1.25 no declara la versión de la app
- **THEN** la versión de la app queda vacía, el runtime es Go 1.25 y la versión mínima del runtime es 1.24

#### Scenario: Binario Go con versión de módulo
- **WHEN** un binario compilado con Go 1.25 declara la versión `v1.68.2` en su módulo principal
- **THEN** la versión de la app es 1.68.2 y el runtime es Go 1.25

#### Scenario: CBOM de una app Go
- **WHEN** se exporta el CBOM con una app Go cuya versión no se conoce
- **THEN** su componente `application` no declara la versión de Go como versión de la app

### Requirement: Detección de apps Electron
El sistema SHALL reconocer las apps Electron sin entrada en la base de conocimiento leyendo la versión de Electron de los archivos que distribuye la app, sin ejecutarla. Con Electron 34 o superior MUST asignar `soporta` para TLS y con una versión anterior `no soporta`, ambas con confianza `media`. Si la versión no puede leerse, la capacidad MUST quedar en `desconocido`.

#### Scenario: App Electron moderna en macOS
- **WHEN** una app de macOS incluye Electron 43.8.9 en su bundle
- **THEN** su capacidad TLS es `soporta`, con fuente "Electron 43.8.9" y confianza `media`

#### Scenario: App Electron antigua
- **WHEN** una app incluye Electron 33.3.0
- **THEN** su capacidad TLS es `no soporta`, con versión mínima de runtime 34

#### Scenario: Proceso auxiliar
- **WHEN** la conexión pertenece a un proceso auxiliar dentro del bundle de una app Electron
- **THEN** se usa la versión de Electron de la app que lo contiene

#### Scenario: Entrada en la base de conocimiento
- **WHEN** una app Electron tiene además una entrada aplicable en la base de conocimiento
- **THEN** prevalece la base de conocimiento

## MODIFIED Requirements

### Requirement: Detección de versión de la aplicación
El sistema SHALL obtener la versión de la app desde el recurso de versión del ejecutable en Windows y desde el `Info.plist` del bundle `.app` que la contiene en macOS. En Linux MUST reportar la versión como desconocida, salvo en OpenSSH y en binarios Go que declaren la versión publicada de su módulo principal.

#### Scenario: Versión en Windows
- **WHEN** en Windows se detecta `chrome.exe`
- **THEN** la versión se toma del recurso de versión del archivo

#### Scenario: Versión en macOS
- **WHEN** en macOS se detecta un ejecutable dentro de `Google Chrome.app`
- **THEN** la versión se toma de `CFBundleShortVersionString` del `Info.plist` del bundle

#### Scenario: App no Go en Linux
- **WHEN** en Linux se detecta una app que no es binario Go ni OpenSSH
- **THEN** la versión es desconocida y la capacidad se basa solo en la base de conocimiento, si aplica sin versión
