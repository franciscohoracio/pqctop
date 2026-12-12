# Spec Delta

## ADDED Requirements

### Requirement: CBOM anonimizado
Cuando se pida anonimizar, el sistema SHALL generar el CBOM sustituyendo el nombre del equipo del componente raíz por `equipo-anonimo` y el directorio personal de cada ruta de ejecutable por `~` (en `/Users/<usuario>`, `/home/<usuario>` y `C:\Users\<usuario>`). También SHALL añadir la propiedad `pqc-monitor:anonymized` = `true` en `metadata`. El resto del inventario MUST ser idéntico al del CBOM sin anonimizar.

#### Scenario: Rutas con usuario
- **WHEN** una app tiene el ejecutable `/Users/ana/Applications/Tool.app/Contents/MacOS/Tool` y se exporta el CBOM anonimizado
- **THEN** la propiedad `pqc-monitor:executable` vale `~/Applications/Tool.app/Contents/MacOS/Tool`

#### Scenario: Nombre del equipo
- **WHEN** el equipo se llama `portatil-ana` y se exporta el CBOM anonimizado
- **THEN** el documento no contiene `portatil-ana` y el componente raíz se llama `equipo-anonimo`

#### Scenario: Sin anonimizar
- **WHEN** se exporta el CBOM sin pedir anonimización
- **THEN** el documento conserva el nombre del equipo y las rutas completas y no lleva la propiedad `pqc-monitor:anonymized`

#### Scenario: Validez del documento anonimizado
- **WHEN** se exporta el CBOM anonimizado de una sesión con conexiones TLS, SSH y QUIC
- **THEN** el documento valida contra el esquema CycloneDX 1.6
