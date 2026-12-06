# IT GRC: matriz de control, evidencia y riesgo

Esta matriz es un **mapeo de laboratorio** a resultados de NIST CSF 2.0, no una certificación ni una declaración de conformidad. NIST describe CSF 2.0 como guía para gestionar riesgo y publica referencias informativas que ayudan a conectar resultados con controles; las correspondencias específicas deben validarse para el sector, jurisdicción y alcance de cada organización [1] [2].

## Registro de control

| ID interno | Resultado CSF 2.0 orientativo | Evidencia del laboratorio | Métrica / criterio | Responsable | Estado |
|---|---|---|---|---|---|
| GRC-GOV-01 | GV.PO, política | Política de uso criptográfico versionada y aprobaciones | Revisar cada trimestre y tras cambio material | GRC | Pendiente |
| GRC-INV-01 | ID.AM, inventario | Inventario de activos, bibliotecas, certificados, KMS y uso criptográfico | Cobertura = activos con inventario reciente / activos en alcance | Ingeniería de plataforma | Pendiente |
| GRC-RSK-01 | ID.RA, evaluación de riesgo | Score explicable, vida útil de datos y riesgo de proveedor | 100% de activos críticos con dueño y tratamiento | Riesgo TI | Pendiente |
| GRC-PRT-01 | PR.DS, protección de datos | Política aprobada, clasificación y requisitos de confidencialidad | Hallazgos de algoritmos no aprobados con excepción vigente o remediación | Criptografía / PKI | Pendiente |
| GRC-MON-01 | DE.CM, monitoreo | Eventos de handshake, certificados y drift | Frescura de fuente y tasa de parseo monitorizadas | SOC | Pendiente |
| GRC-ANL-01 | DE.AE, análisis | Correlación Wazuh/Splunk, contexto del activo, falsos positivos | Cada detección tiene pruebas positiva/negativa | Detección | Pendiente |
| GRC-RESP-01 | RS.MA / RS.AN orientativo | Runbook de triage y expediente de evidencia | SLA y cadena de escalamiento definidos | SOC / respuesta | Pendiente |
| GRC-SUP-01 | GV.SC orientativo | Cuestionario PQC al proveedor, versión y fecha de respuesta | Proveedor crítico revisado; excepción con vencimiento | Compras / GRC | Pendiente |

Los identificadores de categoría son puntos de partida; consulta el Core y la herramienta oficial para validar redacción y aplicabilidad. CSF Informative References son ayudas de mapeo, y NIST advierte que no todas las correspondencias publicadas por terceros constituyen respaldo o validación de NIST [2].

## Registro de riesgos

Para cada riesgo conserva: `risk_id`, activo/servicio, amenaza, impacto, probabilidad cualitativa, score del laboratorio, supuestos, dueño, tratamiento, fecha objetivo, excepción aprobada, evidencia, revisión y riesgo residual. Separa exposición criptográfica de compromiso observado. La puntuación numérica de este laboratorio sirve para ordenar trabajo; no debe reemplazar evaluación empresarial o requisitos regulatorios.

## Evidencia y auditabilidad

Cada hallazgo se debe poder reconstruir a partir de evento original, parser y versión de regla. Conserva `evidence_ref` con acceso restringido, fecha UTC, sistema fuente y huella de integridad. No guardes en el repositorio tokens, claves privadas, secretos TLS, certificados internos sensibles ni registros identificables.

Una excepción debe tener alcance explícito, justificación, aprobador, controles compensatorios y fecha de caducidad. Una excepción vencida genera hallazgo GRC. Una política satisfecha por una muestra sintética no prueba que un control corporativo esté implementado.

## Cuestionario de proveedor PQC

Solicita evidencia verificable sobre: inventario criptográfico del producto; algoritmos y usos soportados; plan y calendario para estándares NIST aplicables; interoperabilidad y modo híbrido si existe; gestión de certificados/PKI; compatibilidad con dispositivos de larga vida; actualizaciones y firma de firmware; pruebas de rendimiento y límites de tamaño; dependencias de bibliotecas; proceso de divulgación de cambios/erratas; soporte contractual; y fecha de la respuesta. CISA y socios publicaron guía específica para estas preguntas en noviembre de 2026 [3].

## Referencias

[1]: https://www.nist.gov/cyberframework "NIST Cybersecurity Framework 2.0"
[2]: https://www.nist.gov/cyberframework/informative-references "NIST CSF 2.0 Informative References"
[3]: https://www.cisa.gov/resources-tools/resources/post-quantum-questions-ask-your-vendors "CISA post-quantum vendor questions"
