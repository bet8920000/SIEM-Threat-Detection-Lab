# SIEM Threat Detection Lab

Laboratorio práctico para aprender monitoreo de registros, análisis de eventos de seguridad y detección de amenazas usando **Wazuh** y **Splunk**.

> **Alcance seguro:** todo el trabajo se realiza en un entorno aislado y con datos sintéticos o sistemas propios autorizados. Este repositorio se centra en visibilidad y detección defensiva; no contiene malware ni instrucciones para atacar sistemas de terceros.

## Objetivos

- Desplegar una arquitectura de laboratorio SIEM reproducible.
- Ingerir y normalizar registros de endpoints y servicios de prueba.
- Crear reglas/consultas para detectar patrones sospechosos.
- Investigar alertas y documentar evidencias, falsos positivos y mitigaciones.
- Comparar flujos de trabajo de análisis en Wazuh y Splunk.

## Componentes previstos

- **Wazuh:** agentes, manager, indexer y dashboard para monitoreo y alertas.
- **Splunk:** búsqueda, paneles y alertas sobre eventos de laboratorio.
- **Fuentes de datos:** registros sintéticos y telemetría de máquinas virtuales propias.

La configuración concreta, versiones y requisitos de recursos se documentarán antes de desplegar cada componente.

## Estructura

```text
.
├── docs/           # arquitectura, instalación y guías de laboratorio
├── detections/     # casos de uso, reglas y consultas defensivas
├── sample-logs/    # datos sintéticos y notas de generación
├── dashboards/     # paneles y búsquedas guardadas
└── scripts/        # utilidades seguras para preparar el laboratorio
```

## Ruta de trabajo

1. Definir recursos y topología del laboratorio.
2. Documentar instalación de Wazuh y Splunk.
3. Incorporar registros sintéticos y verificar su ingesta.
4. Crear casos de detección y registrar resultados.
5. Añadir paneles, pruebas de validación y guía de limpieza.

Consulta [`docs/architecture.md`](docs/architecture.md), [`detections/README.md`](detections/README.md) y [`sample-logs/README.md`](sample-logs/README.md) para comenzar.

## Aviso

Usa únicamente sistemas y datos que poseas o para los que tengas autorización explícita. Mantén el laboratorio aislado de redes de producción y evita subir secretos, tokens, datos personales o registros reales sensibles.
