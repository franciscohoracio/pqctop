# Spec Delta

## ADDED Requirements

### Requirement: Nombres de certificado validados
Antes de usar un nombre del SAN o el CN de un certificado como nombre de host, el sistema SHALL comprobar que es un nombre DNS válido: etiquetas de 1 a 63 caracteres con letras, dígitos o guiones, sin guion al principio ni al final de la etiqueta, longitud total de hasta 253 caracteres y, como mucho, un comodín `*.` inicial. Un nombre que no cumpla MUST descartarse y probarse el siguiente; si ninguno cumple, el destino MUST quedarse solo con la IP.

#### Scenario: SAN con caracteres de fórmula
- **WHEN** el certificado obtenido sin SNI tiene como primer SAN `=HYPERLINK(...)` y como segundo `edge.example.com`
- **THEN** el destino usa `edge.example.com` con fuente `certificado`

#### Scenario: Ningún nombre válido
- **WHEN** ningún SAN ni el CN del certificado es un nombre DNS válido
- **THEN** el destino conserva solo la IP
