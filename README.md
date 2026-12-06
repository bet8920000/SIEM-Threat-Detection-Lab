# SIEM Threat Detection Lab

Laboratorio defensivo práctico que combina **Wazuh + Splunk**, monitoreo criptográfico, **IT GRC** y preparación para criptografía poscuántica (PQC). Su componente diferenciador es un inventario observable de algoritmos, protocolos, certificados y dependencias unido a evidencia de control y un índice matemático transparente para priorizar migraciones.

> **Alcance seguro:** todo el trabajo se realiza en un entorno aislado y con datos sintéticos o sistemas propios autorizados. Este repositorio se centra en visibilidad y detección defensiva; no contiene malware ni instrucciones para atacar sistemas de terceros. “Cuántica” significa preparar migración criptográfica; no detectar computadoras cuánticas.

## Módulos técnicos

- Plano técnico detallado con arquitectura, esquema de eventos, patrones, puntuación matemática y comandos: [`docs/technical-blueprint.md`](docs/technical-blueprint.md).
- Matriz IT GRC con resultados CSF 2.0 orientativos, evidencia y métricas: [`docs/grc-control-matrix.md`](docs/grc-control-matrix.md).
- Consultas SPL para violaciones, deriva, inventario, certificados, señales agregadas y excepciones: [`detections/splunk-queries.spl`](detections/splunk-queries.spl).
- Reglas Wazuh ilustrativas: [`detections/wazuh-local.xml`](detections/wazuh-local.xml).
- Datos JSONL sintéticos: [`sample-logs/crypto-events.jsonl`](sample-logs/crypto-events.jsonl).
- Analizador Python transparente y sin dependencias: [`scripts/analyze_crypto_events.py`](scripts/analyze_crypto_events.py).

Prueba el analizador desde la raíz: `python3 scripts/analyze_crypto_events.py sample-logs/crypto-events.jsonl`.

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
