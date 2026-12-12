# Spec Delta

## ADDED Requirements

### Requirement: CBOM anónimo desde el CLI
El CLI SHALL aceptar `--anonymize` junto con `--cbom` para emitir el CBOM anonimizado por la salida estándar. Usar `--anonymize` sin `--cbom` MUST terminar con un mensaje de error y código de salida distinto de cero.

#### Scenario: CBOM anónimo en CI
- **WHEN** el usuario ejecuta `pqc-monitor --cbom --anonymize > inventario.cdx.json`
- **THEN** el archivo es un CBOM CycloneDX 1.6 válido sin el nombre del equipo ni el nombre del usuario, y el código de salida es 0

#### Scenario: Flag sin CBOM
- **WHEN** el usuario ejecuta `pqc-monitor --json --anonymize`
- **THEN** la herramienta termina con código distinto de cero y un mensaje que indica que `--anonymize` solo aplica a `--cbom`
