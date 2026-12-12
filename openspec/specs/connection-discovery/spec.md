# connection-discovery Specification

## Purpose

Descubrir las conexiones de red salientes del equipo, atribuirlas a la aplicación que las abrió y darles un nombre de host confiable, sin requerir permisos de administrador.

## Requirements

### Requirement: Enumeración periódica de conexiones TCP
El sistema SHALL leer las conexiones TCP activas del sistema operativo a un intervalo configurable (por defecto 2 s) en Windows, macOS y Linux, sin requerir permisos de administrador ni drivers.

#### Scenario: Lectura sin privilegios
- **WHEN** el usuario ejecuta la herramienta como usuario normal en cualquiera de los tres sistemas operativos
- **THEN** el sistema obtiene la lista de conexiones TCP establecidas sin pedir elevación de privilegios

#### Scenario: Intervalo configurable
- **WHEN** el usuario inicia la herramienta con un intervalo de 5 s
- **THEN** el sistema lee las conexiones cada 5 s

### Requirement: Atribución de conexión a proceso
El sistema SHALL asociar cada conexión con el PID del proceso dueño y, cuando sea accesible, con su nombre y la ruta de su ejecutable. Si el proceso no es accesible, MUST conservar la conexión y marcarla como "sin acceso" en lugar de descartarla.

#### Scenario: Proceso propio
- **WHEN** una conexión pertenece a un proceso del usuario actual
- **THEN** la conexión registra el PID, el nombre del proceso y la ruta del ejecutable

#### Scenario: Proceso inaccesible
- **WHEN** una conexión pertenece a un proceso protegido o de otro usuario cuyo nombre no puede leerse
- **THEN** la conexión aparece con su PID y la etiqueta "sin acceso" y no se omite

### Requirement: Exclusión de destinos no relevantes
El sistema SHALL ignorar las conexiones cuyo destino remoto sea una dirección de loopback, link-local o multicast.

#### Scenario: Conexión a loopback
- **WHEN** un proceso tiene una conexión hacia 127.0.0.1 o ::1
- **THEN** esa conexión no aparece en el inventario ni se sondea

### Requirement: Historial de sesión
El sistema SHALL conservar durante toda la sesión cada conexión observada, con la fecha y hora en que se vio por primera y por última vez, aunque la conexión ya se haya cerrado.

#### Scenario: Conexión de corta duración
- **WHEN** una conexión se observa en una lectura y desaparece en la siguiente
- **THEN** sigue en el inventario de la sesión con su `first_seen` y `last_seen` y queda marcada como inactiva

#### Scenario: Conexión repetida
- **WHEN** la misma app vuelve a conectarse al mismo destino
- **THEN** se actualiza el `last_seen` del registro existente en lugar de crear uno duplicado

### Requirement: Resolución de nombre de host con nivel de confianza
El sistema SHALL intentar asociar a cada IP de destino un nombre de host y registrar la fuente y la confianza del nombre: `dns-cache` (alta), `ptr` (aproximada) o `certificado` (aproximada). Sin fuente disponible, MUST usar solo la IP.

#### Scenario: Caché DNS en Windows
- **WHEN** en Windows la caché DNS del sistema contiene una entrada que resuelve a la IP de destino
- **THEN** el destino usa ese nombre con fuente `dns-cache` y confianza alta

#### Scenario: Resolución inversa validada
- **WHEN** no hay entrada en la caché DNS y la resolución inversa PTR devuelve un nombre que vuelve a resolver a la misma IP
- **THEN** el destino usa ese nombre con fuente `ptr` y confianza aproximada

#### Scenario: Resolución inversa no validada
- **WHEN** la resolución PTR devuelve un nombre que no resuelve de vuelta a la misma IP
- **THEN** ese nombre se descarta

#### Scenario: Nombre desde certificado
- **WHEN** no hay nombre por DNS ni por PTR y un sondeo TLS sin SNI obtiene un certificado
- **THEN** el destino usa el primer nombre DNS del SAN (o el CN) con fuente `certificado` y confianza aproximada
