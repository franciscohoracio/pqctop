# Spec Delta

## ADDED Requirements

### Requirement: Validación previa y guía interactiva al activar captura
Cuando el usuario pulse «Activar captura» o «Ver permisos», la GUI SHALL consultar el diagnóstico previo del sistema operativo antes de intentar iniciar la captura y mostrar sus resultados en el modal de captura. Si el equipo no cumple algún requisito, MUST presentar la lista de comprobaciones con su estado, pasos concretos con comandos copiables en un clic y un botón para volver a verificar sin cerrar la aplicación.

#### Scenario: Activación con requisitos cumplidos
- **WHEN** el usuario pulsa «Activar captura» y el diagnóstico previo devuelve `ready: true`
- **THEN** el modal muestra el resumen de privacidad/alcance junto con las comprobaciones en estado correcto y permite confirmar para activar la captura

#### Scenario: Activación con requisitos faltantes
- **WHEN** el usuario pulsa «Activar captura» y el diagnóstico previo devuelve `ready: false`
- **THEN** el modal muestra qué requisitos fallaron, ofrece botones para copiar cada comando de solución y permite pulsar «Verificar de nuevo» para reevaluar el estado del sistema operativo

#### Scenario: Re-verificación exitosa tras corregir permisos
- **WHEN** el usuario corrige los permisos en su sistema operativo y pulsa «Verificar de nuevo» en el modal
- **THEN** la GUI vuelve a consultar el diagnóstico previo, actualiza el checklist a listo y habilita activar la captura directamente desde el mismo modal

## MODIFIED Requirements

### Requirement: Ayuda integrada
La GUI SHALL incluir una sección de ayuda con:
- qué es *harvest now, decrypt later* y qué es la PQC híbrida;
- qué mide y qué no (capacidad estimada vs. negociación observada, captura opcional solo de handshakes, QUIC y procesos sin acceso);
- aviso de que la captura solo observa handshakes nuevos y que reiniciar una app con conexiones previas suele marcarla como `observada`;
- cómo conceder permiso de captura en cada SO y leyenda de veredictos.

#### Scenario: Consulta de limitaciones
- **WHEN** el usuario abre la ayuda con la captura desactivada
- **THEN** se indica explícitamente que los veredictos son estimaciones y que la negociación real solo se observa con la captura activada

#### Scenario: Explicación de reinicio de aplicaciones para observar handshakes
- **WHEN** el usuario consulta la sección de ayuda sobre captura pasiva
- **THEN** se explica que las conexiones abiertas antes de activar la captura siguen como estimadas y que reiniciar la aplicación normalmente provoca un nuevo handshake observable que la marca como observada
