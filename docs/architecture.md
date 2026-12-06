# Arquitectura del laboratorio

## Diseño inicial

El laboratorio se plantea como un entorno aislado con uno o más endpoints de prueba que envían telemetría a Wazuh y/o Splunk. Los servicios SIEM deben exponerse solo a la red local del laboratorio y protegerse con credenciales seguras.

```text
[Endpoints de prueba] ──> [Wazuh agent/manager] ──> [Wazuh indexer/dashboard]
          └─────────────> [Splunk Universal Forwarder] ──> [Splunk]
```

## Decisiones pendientes

- Método de despliegue y versiones compatibles.
- Recursos disponibles (CPU, RAM y almacenamiento).
- Sistema operativo de los endpoints de prueba.
- Si se usará una VM única o varias máquinas aisladas.
- Fuentes sintéticas que se utilizarán para validar las detecciones.

## Controles de seguridad

- No conectar servicios del laboratorio a redes de producción.
- No publicar puertos de administración en Internet.
- Usar credenciales únicas y no guardarlas en el repositorio.
- Mantener snapshots o copias para restablecer el laboratorio.
- Usar datos sintéticos o debidamente anonimizados.
