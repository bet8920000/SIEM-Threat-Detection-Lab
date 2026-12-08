<div align="center">

<img src="assets/project-banner.svg" alt="SIEM Threat Detection Lab — banner SOC defensivo" width="100%" />

# SIEM Threat Detection Lab

**Laboratorio de detección de amenazas, análisis SOC y evidencia defensiva explicable**

[![Lab status](https://img.shields.io/badge/LAB_STATUS-ACTIVE-22C55E?style=for-the-badge)](https://github.com/bet8920000/SIEM-Threat-Detection-Lab)
[![Telemetry](https://img.shields.io/badge/TELEMETRY-SYNTHETIC-F4C95D?style=for-the-badge)](sample-logs/README.md)
[![Focus](https://img.shields.io/badge/FOCUS-BLUE_TEAM%20%2F%20SOC-4B8DFF?style=for-the-badge)](detections/README.md)
[![Python](https://img.shields.io/badge/PYTHON-3.x-3776AB?style=for-the-badge&logo=python&logoColor=white)](scripts/README.md)

**Wazuh rules · Splunk SPL · synthetic JSONL · crypto posture · graph guard · report-only evidence**

</div>

> [!IMPORTANT]
> Este repositorio es un laboratorio aislado para endpoints autorizados y telemetría sintética. Los paneles visuales incluidos son **mockups conceptuales**, no capturas de una plataforma SIEM en producción. No se declaran métricas de cobertura, integraciones activas ni resultados de red que no estén presentes en el código o en los fixtures.

## SOC visual overview

<img src="assets/soc-siem-dashboard.svg" alt="Panel conceptual de postura SOC y SIEM con telemetría sintética" width="100%" />

El proyecto combina patrones defensivos de **Wazuh** y **Splunk** para normalizar eventos, documentar reglas, generar candidatos de revisión y mantener referencias de evidencia. Los resultados experimentales no deben utilizarse para bloquear automáticamente acciones de producción.

### Lo que representa este laboratorio

- Detección y correlación de eventos de autenticación, host, red y criptografía.
- Reglas Wazuh y consultas SPL como plantillas que deben validarse en la versión desplegada.
- Fixtures JSONL acotados, con `source` y `evidence_ref` explícitos, sin secretos ni datos reales.
- Análisis report-only: el pipeline local no ejecuta enforcement.
- Controles de frontera para reducir rutas innecesarias, exigir aprobación explícita y limitar blast radius.

## Architecture and network topology

<img src="assets/architecture-topology.svg" alt="Arquitectura defensiva del laboratorio desde fuentes autorizadas hasta revisión" width="100%" />

La arquitectura documentada sigue este flujo:

```text
Authorized sources / synthetic fixtures
  ├─ endpoint configuration, file integrity, authentication
  ├─ PKI and TLS termination metadata
  ├─ KMS metadata (never key material)
  └─ software and vendor crypto inventories
             │ UTC normalization + parser version
             ▼
Common JSON events → Wazuh rules/SCA + Splunk SPL/RBA (optional)
             │
             ▼
explained finding → risk owner → evidence reference → remediation
```

Consulta la [arquitectura detallada](docs/architecture.md) y el diseño de [arquitectura resiliente a agentes](docs/agent-resilient-architecture.md). Nunca expongas paneles administrativos a Internet público; utiliza redes aisladas, identidades únicas, credenciales de corta duración y mínimo privilegio.

## Threat hunting console

<img src="assets/threat-hunting-console.svg" alt="Consola conceptual de threat hunting sobre eventos JSONL sintéticos" width="100%" />

La consola visual refleja campos que sí aparecen en los fixtures del repositorio, como `event_type`, `outcome`, `source`, `host_id`, `timestamp` y `evidence_ref`. La vista no simula una consulta remota: representa análisis local sobre fixtures controlados.

Ejemplo reproducible:

```bash
python3 scripts/lab_pipeline.py sample-logs/lab-pipeline-events.jsonl
python3 scripts/analyze_crypto_events.py sample-logs/crypto-events.jsonl
python3 scripts/information_metrics.py sample-logs/information-events.jsonl --x event_type --y outcome
```

## Threat detection evidence

Estos paneles muestran la cadena operativa del laboratorio con los datos disponibles en el repositorio. Las señales de autenticación e integridad provienen de `sample-logs/lab-pipeline-events.jsonl`; la validación de criptografía y las reglas Wazuh provienen de sus archivos correspondientes.

### Fuerza bruta simulada: autenticaciones fallidas

<img src="assets/brute-force-auth-detection.svg" alt="Detección de cinco autenticaciones fallidas sintéticas con el hallazgo F-0001" width="100%" />

El pipeline agrupa cinco eventos `auth_failure` para `principal-test-7` y genera el candidato `F-0001` con la regla `AUTH-FAILURE-BURST-01`. La salida mantiene `actions_executed: false` y el modo `report_only`.

### File Integrity Monitoring: modificación observada

<img src="assets/file-integrity-monitoring.svg" alt="Panel de File Integrity Monitoring para el evento sintético evt-008" width="100%" />

`evt-008` procede de `synthetic-integrity` y registra `integrity_change` sobre `config-sim-1`. El pipeline lo convierte en `F-0004`, que requiere revisión del propietario y verificación independiente.

### Actividad sospechosa de red: análisis y correlación

<img src="assets/suspicious-network-correlation.svg" alt="Flujo de correlación SPL para anomalías de handshake y deriva de protocolo" width="100%" />

La consulta SPL existente correlaciona `crypto_handshake` por `asset_id`, compara el protocolo actual con su baseline y revisa `anomaly` o cambios sin `change_id`. El repositorio no incluye un fixture `crypto_handshake`, por lo que este panel representa la regla operativa y no un resultado de red.

### Validación de detecciones

<img src="assets/detection-validation-panel.svg" alt="Panel de validación con ocho registros, cuatro hallazgos y catálogo Wazuh" width="100%" />

La ejecución local procesó ocho registros, generó cuatro candidatos de revisión y no ejecutó acciones. El catálogo Wazuh documenta las reglas `100501` a `100505`; valida cada regla con `wazuh-logtest` en la versión desplegada antes de instalarla.

## MITRE ATT&CK-oriented detection map

<img src="assets/mitre-attack-panel.svg" alt="Panel conceptual de mapeo defensivo a MITRE ATT&CK" width="100%" />

El mapeo sirve como vocabulario de análisis y documentación. No significa que el laboratorio tenga cobertura completa o telemetría en vivo de cada técnica.

| ID | Caso defensivo | Implementación actual |
|---|---|---|
| DET-001 | Unapproved crypto use without an authorized change | SPL, Wazuh |
| DET-002 | PQC exposure combined with sensitive/long-lived data | SPL, Python |
| DET-003 | Protocol/algorithm drift outside change window | SPL |
| DET-004 | Low coverage or stale inventory | SPL, Wazuh |
| DET-005 | Expired or soon-to-expire certificate | SPL, Wazuh |
| DET-006 | Multiple weak signals for one asset | SPL; optional RBA |
| DET-007 | Expired, unapproved, or ownerless GRC exception | SPL |
| DET-008 | Evidence-batch integrity gap | Future design |
| DET-009 | Agent attempts a protected action outside policy | Graph guard, Splunk |
| DET-010 | Agent tool-call burst, denial surge, or unexpected egress | Dynamics simulation, Splunk |

Las reglas y consultas viven en [`detections/`](detections/), incluyendo [`splunk-queries.spl`](detections/splunk-queries.spl), [`agentic-splunk-queries.spl`](detections/agentic-splunk-queries.spl) y [`wazuh-local.xml`](detections/wazuh-local.xml). Son plantillas: prueba las reglas Wazuh con `wazuh-logtest` en la versión instalada y valida SPL en tu entorno Splunk.

## Incident investigation workflow

<img src="assets/incident-investigation-panel.svg" alt="Panel conceptual del flujo de investigación de incidentes" width="100%" />

El flujo de revisión es deliberadamente conservador:

```text
Alert / candidate generated
          ↓
Triage: severity + MITRE context
          ↓
Log analysis: raw JSON + IOC extraction
          ↓
Timeline: fixture-local context
          ↓
TP / FP decision with uncertainty
          ↓
Owner + evidence reference + remediation
```

Los scripts producen evidencia explicable y reportes de revisión; no contienen un mecanismo para bloquear automáticamente producción. El [pipeline defensivo de referencia](docs/reference-lab-pipeline.md) detalla validación de esquema, correlación y digest de entrada.

## Kali-style execution view

<img src="assets/kali-terminal.svg" alt="Ventana de terminal Kali Linux conceptual con controles rojo amarillo verde" width="100%" />

Comandos locales principales:

```bash
python3 scripts/analyze_crypto_events.py sample-logs/crypto-events.jsonl
python3 scripts/graph_guard.py sample-logs/agent-attack-graph.json
python3 scripts/dynamics_stress.py
python3 scripts/verify_security_state_machine.py
python3 scripts/verify_security_state_machine.py --inject-unsafe-dispatch
python3 scripts/information_metrics.py sample-logs/information-events.jsonl --x event_type --y outcome
python3 scripts/lab_pipeline.py sample-logs/lab-pipeline-events.jsonl
python3 -m unittest discover -s tests -v
```

El harness de resource guardrails solo debe ejecutarse bajo un parent cgroup v2 explícitamente delegado, con los controladores `cpu`, `memory` y `pids` habilitados para grupos hijos. Revisa las [instrucciones de scripts](scripts/README.md); no habilita controladores, no requiere root y no aplica límites globales al host.

## Repository modules

- [Technical blueprint](docs/technical-blueprint.md): esquema de eventos SIEM/PQC, detecciones criptográficas, ecuaciones y comandos seguros.
- [IT GRC control matrix](docs/grc-control-matrix.md): controles ilustrativos, evidencia, métricas y ownership.
- [Agent-resilient architecture](docs/agent-resilient-architecture.md): reachability, mediación zero-trust, aislamiento multiagente y stress testing.
- [Vision and research roadmap](docs/vision-and-research-roadmap.md): alcance por fases, selección tecnológica y métricas de evaluación.
- [Web authentication and runtime protection](docs/web-authentication-and-runtime-protection.md): WebAuthn incremental, sesión, cookies, CSRF, políticas de scripts y correlación.
- [Advanced mathematical security methods](docs/advanced-mathematical-security-methods.md): readiness Module-LWE, model checking acotado y métricas de telemetría con limitaciones explícitas.
- [ATPECP bounded mathematical system](docs/atpecp-mathematical-system.md): invariantes de riesgo, propagación de grafos, presupuesto, auditoría y seguridad finite-state.
- [Offline MFA posture audit](audits/README.md): revisión autorizada de configuración con cobertura ponderada, escenarios y límites offline.
- [Linux host security integration roadmap](docs/linux-host-security-integration.md): auditoría/eBPF, cgroups/namespaces/seccomp, políticas de red e integridad.
- [Reference defensive lab pipeline](docs/reference-lab-pipeline.md): ingesta JSONL acotada, validación, candidatos y evidencia report-only.
- [Dashboards README](dashboards/README.md): ubicación prevista para exports Wazuh/Splunk sin secretos.
- [Sample logs README](sample-logs/README.md): alcance y uso de los fixtures sintéticos.

## Synthetic data boundary

Los datos de ejemplo están identificados por fuentes como `synthetic_inventory`, `synthetic_pki`, `synthetic_auth`, `synthetic_ci_audit` y `synthetic_asset_discovery`. Los archivos [`sample-logs/crypto-events.jsonl`](sample-logs/crypto-events.jsonl), [`sample-logs/information-events.jsonl`](sample-logs/information-events.jsonl), [`sample-logs/lab-pipeline-events.jsonl`](sample-logs/lab-pipeline-events.jsonl) y [`sample-logs/agent-attack-graph.json`](sample-logs/agent-attack-graph.json) son fixtures de laboratorio.

No guardes credenciales, secretos, direcciones internas sensibles ni material criptográfico en prompts, logs o fixtures. Un hash por sí solo no demuestra quién generó un registro ni que se almacenó de forma inmutable; conserva la evidencia sensible en un repositorio controlado y referencia `evidence_ref`.

## Validation and tests

```bash
python3 -m unittest discover -s tests -v
```

La suite cubre validación de límites, duplicados, timestamps fuera de orden, digest de bytes, candidatos esperados del fixture, invariantes del modelo de seguridad, auditoría MFA y guardrails de recursos. El objetivo es que las demostraciones sean reproducibles y fallen de forma segura ante inputs no aprobados.

## Repository structure

```text
SIEM-Threat-Detection-Lab/
├── assets/                       # banner and original SOC/SIEM SVG visuals
├── audits/                       # authorized MFA posture audit
├── config/                       # example resource-guardrail profile
├── dashboards/                   # dashboard export guidance
├── detections/                   # Splunk SPL and Wazuh templates
├── docs/                         # architecture, GRC, PQC and runtime design
├── labs/                         # bounded defensive kernel lab
├── sample-logs/                  # synthetic JSONL and graph fixtures
├── scripts/                      # analyzers, pipeline, guardrails and models
├── tests/                        # unit and invariant tests
├── SECURITY.md
├── CONTRIBUTING.md
└── README.md
```

## Safety and scope

Este proyecto es para laboratorios aislados, datos sintéticos y sistemas propios o explícitamente autorizados. Ningún diseño puede prometer que un sistema sea imposible de penetrar. El objetivo es eliminar rutas innecesarias, someter cada acción a autorización externa al modelo, detectar comportamiento inseguro y limitar el blast radius.

La referencia a “quantum” significa readiness para migración criptográfica, no detección de ordenadores cuánticos. Para reportar vulnerabilidades, consulta [`SECURITY.md`](SECURITY.md); para requisitos de contribución, consulta [`CONTRIBUTING.md`](CONTRIBUTING.md). El workflow de resource guardrails es manual por diseño y requiere un runner self-hosted dedicado y revisado; no es un job general de GitHub-hosted CI.

<div align="center">

**Built for defensive research · synthetic telemetry · explainable SOC workflows**

</div>
