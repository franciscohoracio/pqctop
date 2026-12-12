# local-access-security Specification

## Purpose

Garantizar que solo el usuario del equipo pueda ver el inventario de procesos y conexiones a través de la GUI y la API locales, y que otras páginas web abiertas en el navegador no puedan leerlos ni dispararlos.

## Requirements

### Requirement: Escucha solo en loopback
En el modo por defecto (app de escritorio nativa) el sistema MUST NOT abrir ningún puerto TCP local; toda la comunicación UI ↔ Go ocurre en memoria dentro del proceso. Cuando el usuario activa explícitamente el modo `--web`, el servidor HTTP SHALL escuchar únicamente en 127.0.0.1, en un puerto aleatorio por defecto o en el que indique el usuario, y MUST NOT aceptar conexiones desde otras interfaces de red.

#### Scenario: Acceso desde otra máquina
- **WHEN** otro equipo de la red intenta conectarse al puerto de la GUI
- **THEN** la conexión no se establece

#### Scenario: Puerto ocupado
- **WHEN** el usuario fija un puerto que ya está en uso
- **THEN** la herramienta termina con un error claro que indica que el puerto está ocupado

### Requirement: Token de sesión
El sistema SHALL generar al iniciar un token aleatorio de al menos 128 bits, incluirlo en la URL que abre la GUI y guardarlo en una cookie `HttpOnly` y `SameSite=Strict`. Todas las rutas de la API MUST rechazar con 401 las peticiones sin un token válido.

#### Scenario: Petición sin token
- **WHEN** se llama a la API de snapshot sin cookie ni token
- **THEN** la respuesta es 401 y no incluye datos

#### Scenario: Acceso con la URL de arranque
- **WHEN** el usuario abre la URL con el token
- **THEN** se establece la cookie y la GUI carga los datos

### Requirement: Validación del header Host
El servidor SHALL rechazar con 403 toda petición cuyo header `Host` no sea `127.0.0.1:<puerto>` ni `localhost:<puerto>`.

#### Scenario: Ataque de DNS rebinding
- **WHEN** llega una petición con `Host: atacante.example:<puerto>`
- **THEN** la respuesta es 403

### Requirement: Sin acceso cruzado entre orígenes
El servidor MUST NOT emitir cabeceras CORS que permitan otros orígenes. SHALL enviar `Content-Security-Policy: default-src 'self'` en las respuestas de la GUI y rechazar las peticiones `POST` cuyo `Origin` no sea el de la propia GUI.

#### Scenario: Página externa intenta lanzar un sondeo
- **WHEN** una página de otro origen envía un `POST` a la API de prueba manual
- **THEN** la petición se rechaza y no se ejecuta ningún sondeo

### Requirement: Sin persistencia ni telemetría
El sistema MUST NOT escribir en disco datos de la sesión salvo las exportaciones que pida el usuario, y MUST NOT enviar datos a ningún servicio externo. Las únicas conexiones salientes permitidas son los sondeos.

#### Scenario: Cierre de la herramienta
- **WHEN** el usuario cierra la herramienta sin exportar
- **THEN** no queda en disco ningún archivo con datos de la sesión
