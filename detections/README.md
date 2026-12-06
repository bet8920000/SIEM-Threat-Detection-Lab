# Casos de detección

El catálogo usa eventos sintéticos, normalizados y sin secretos. Cada caso debe documentar objetivo, fuente, lógica, prueba positiva/negativa, falsos positivos, mapeo GRC, dueño y respuesta. Las reglas son ejemplos; adáptalas y valídalas antes de desplegar.

| ID | Caso | Implementación inicial |
|---|---|---|
| DET-001 | Uso criptográfico no aprobado sin cambio autorizado | SPL, Wazuh |
| DET-002 | Exposición PQC con datos sensibles/de larga vida | SPL, Python |
| DET-003 | Deriva de protocolo/algoritmo fuera de ventana de cambio | SPL |
| DET-004 | Cobertura baja o inventario desactualizado | SPL, Wazuh |
| DET-005 | Certificado expirado o próximo a expirar | SPL, Wazuh |
| DET-006 | Varias señales débiles sobre un activo | SPL; RBA opcional |
| DET-007 | Excepción GRC vencida, no aprobada o sin dueño | SPL |
| DET-008 | Integridad de evidencia/lote | Diseño futuro |

Archivos de implementación: [`splunk-queries.spl`](splunk-queries.spl), [`wazuh-local.xml`](wazuh-local.xml), [`../scripts/analyze_crypto_events.py`](../scripts/analyze_crypto_events.py) y [`../sample-logs/crypto-events.jsonl`](../sample-logs/crypto-events.jsonl). El esquema, las ecuaciones y los comandos están en [`../docs/technical-blueprint.md`](../docs/technical-blueprint.md).

Prueba reglas Wazuh con `wazuh-logtest` en la versión instalada y valida SPL en tu entorno antes de producción. El score es un índice experimental para ordenar revisión humana; no debe bloquear operaciones automáticamente.
