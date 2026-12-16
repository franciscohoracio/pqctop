# Spec Delta

## ADDED Requirements

### Requirement: Prueba manual aplicada a un destino de la sesión
El sistema SHALL permitir asociar una prueba manual a un destino de la sesión (IP, puerto y transporte). La prueba MUST conectarse a esa misma IP y puerto, enviar como SNI el nombre indicado, ignorar la caché y respetar las exclusiones. Si el sondeo clasifica el servidor, el resultado y el nombre MUST aplicarse a ese destino y recalcular su veredicto.

#### Scenario: Destino resuelto con un nombre
- **WHEN** `203.0.113.10:443` quedó `indeterminado` por falta de nombre y el usuario lo prueba con `api.example.com`, que negocia X25519MLKEM768
- **THEN** la conexión pasa a llamarse `api.example.com`, su servidor queda en `pqc` y su veredicto se recalcula con evidencia `estimada`

#### Scenario: Prueba fallida
- **WHEN** la prueba asociada a un destino termina en error
- **THEN** el usuario ve el error y la conexión conserva su nombre, su sondeo y su veredicto anteriores

#### Scenario: Conexión con un nombre mejor
- **WHEN** otra conexión al mismo destino ya tiene un nombre `sni-observado`
- **THEN** esa conexión conserva su nombre y su sondeo

#### Scenario: Prueba manual independiente
- **WHEN** el usuario prueba un host sin asociarlo a ningún destino
- **THEN** ninguna conexión de la sesión cambia

### Requirement: Validación de la prueba asociada
El sistema MUST rechazar sin enviar ningún sondeo una prueba asociada a un destino que no esté en la sesión, o cuyo nombre no sea un nombre DNS válido, e indicar el motivo.

#### Scenario: Destino ajeno a la sesión
- **WHEN** se pide aplicar una prueba a una IP y puerto con los que ninguna app se ha conectado
- **THEN** se devuelve un error y no se abre ninguna conexión

#### Scenario: IP en lugar de nombre
- **WHEN** se pide aplicar una prueba usando una dirección IP como nombre
- **THEN** se devuelve un error que pide el nombre del servicio

### Requirement: Nombre del usuario en los sondeos siguientes
Durante la sesión, el sistema SHALL usar el nombre indicado por el usuario como SNI en los sondeos posteriores de ese destino y asignarlo a las conexiones nuevas hacia él, salvo que exista un nombre de mayor precedencia. Un sondeo iniciado antes con otro nombre MUST NOT sobrescribir el resultado aplicado.

#### Scenario: Lectura periódica posterior
- **WHEN** se aplicó `api.example.com` a un destino y después ocurre una nueva lectura de conexiones
- **THEN** el destino conserva su nombre y su veredicto, sin volver a `indeterminado` por un sondeo sin SNI

#### Scenario: Otra app se conecta al mismo destino
- **WHEN** una segunda app abre una conexión a ese destino
- **THEN** su conexión usa `api.example.com` con fuente `usuario`

#### Scenario: Sondeo anterior que termina tarde
- **WHEN** un sondeo sin nombre seguía en curso al aplicar la prueba y termina después con error
- **THEN** el resultado aplicado se conserva
