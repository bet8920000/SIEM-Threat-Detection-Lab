
<div align="center">

# 🛡️ SIEM Threat Detection Lab
### **Laboratorio Práctico de Detección de Amenazas, Correlación de Logs e Investigación SOC**

*Detección basada en reglas y telemetría • Respuesta estructurada • Entorno controlado de laboratorio*

<br>

![Status](https://img.shields.io/badge/LAB_STATUS-ACTIVE-22C55E?style=for-the-badge)
![Focus](https://img.shields.io/badge/FOCUS-BLUE_TEAM_%2F_SOC-3B82F6?style=for-the-badge)
![Telemetry](https://img.shields.io/badge/TELEMETRY-SIMULATED_%26_LAB-8B5CF6?style=for-the-badge)
![License](https://img.shields.io/github/license/bet8920000/SIEM-Threat-Detection-Lab?style=for-the-badge)

<br>

[![DETECTION RULES](https://img.shields.io/badge/DETECTION_RULES-VIEW-1E293B?style=for-the-badge&logo=github&logoColor=white)](https://github.com/bet8920000/SIEM-Threat-Detection-Lab)
[![PLAYBOOKS](https://img.shields.io/badge/PLAYBOOKS-DOCS-1E293B?style=for-the-badge&logo=readthedocs&logoColor=white)](https://github.com/bet8920000/SIEM-Threat-Detection-Lab)
[![LOG SOURCES](https://img.shields.io/badge/LOG_SOURCES-LAB-2563EB?style=for-the-badge&logo=databricks&logoColor=white)](https://github.com/bet8920000/SIEM-Threat-Detection-Lab)
[![MITRE ATT&CK](https://img.shields.io/badge/MAPPING-MITRE_ATT%26CK-0F172A?style=for-the-badge&logo=shield&logoColor=white)](https://github.com/bet8920000/SIEM-Threat-Detection-Lab)

</div>

<br>

<div align="center">

| **SOC** | **SIEM** | **LAB** | **LOGS** |
| :---: | :---: | :---: | :---: |
| **Blue Team**<br><sub>THREAT DETECTION</sub> | **Correlation**<br><sub>ALERT TRIAGE</sub> | **Isolated**<br><sub>SAFE ENVIRONMENT</sub> | **Structured**<br><sub>AUDIT & ANALYSIS</sub> |

</div>

<br>

<div align="center">

| PLATFORMS & ENVIRONMENTS |
| :---: |
| <table><tr><td align="center" width="120"><img src="https://cdn.simpleicons.org/linux/FCC624" width="36" /><br><b>Linux</b></td><td align="center" width="120"><img src="https://cdn.simpleicons.org/ubuntu/E95420" width="36" /><br><b>Ubuntu</b></td><td align="center" width="120"><img src="https://cdn.simpleicons.org/kalilinux/557C94" width="36" /><br><b>Kali Linux</b></td><td align="center" width="120"><img src="https://cdn.simpleicons.org/python/3776AB" width="36" /><br><b>Python</b></td><td align="center" width="120"><img src="https://cdn.simpleicons.org/postgresql/4169E1" width="36" /><br><b>PostgreSQL</b></td></tr></table> |

</div>

---

**SIEM Threat Detection Lab** es un laboratorio enfocado en el diseño de reglas de detección, análisis de eventos de seguridad, investigación de incidentes y documentación de flujos de triaje en entornos controlados.

> [!IMPORTANT]
> **Alcance del Laboratorio:** Todas las pruebas, alertas y conjuntos de registros se ejecutan en entornos aislados con datos de laboratorio o simulados. No contiene credenciales reales ni conexiones a infraestructuras productivas.

---

## 🎯 Escenarios y Casos de Uso

* **Autenticación y Acceso:** Detección de intentos fallidos repetitivos, accesos fuera de horario o escalamiento de privilegios.
* **Actividad de Red y Host:** Análisis de conexiones anómalas, ejecución sospechosa de procesos y cambios críticos en el sistema.
* **Correlación y Triage:** Priorización de alertas mediante contexto, severidad y trazabilidad paso a paso para analistas.
* **Documentación de Respuesta:** Registro claro de hallazgos, indicadores observados y acciones recomendadas.

---

## 🧪 Flujo de Trabajo en el Laboratorio

```text
[ Generación de Eventos / Logs de Lab ]
                  │
                  ▼
[ Ingesta y Normalización de Campos ]
                  │
                  ▼
[ Evaluación de Reglas y Correlación ]
                  │
                  ▼
[ Generación de Alerta y Contexto ]
                  │
                  ▼
[ Investigación, Triage y Documentación ]

A defensive lab combining **Wazuh + Splunk**, cryptographic monitoring, **IT GRC**, post-quantum readiness, and graph-based containment of autonomous AI agents. Its distinguishing feature is a traceable inventory of algorithms, protocols, certificates, dependencies, permissions, and agent-to-resource paths, paired with explainable risk prioritization.

> **Safety and scope:** this project is for isolated labs, synthetic data, and systems you own or are explicitly authorized to assess. No design can promise that a system is impossible to penetrate. The objective is to remove unnecessary paths, constrain every action, detect unsafe behavior, and limit blast radius. “Quantum” refers to cryptographic migration readiness, not detection of quantum computers.

## Project modules

- [Technical blueprint](docs/technical-blueprint.md): SIEM/PQC event schema, crypto detections, equations, and safe commands.
- [IT GRC control matrix](docs/grc-control-matrix.md): illustrative control mapping, evidence, metrics, and ownership.
- [Agent-resilient architecture](docs/agent-resilient-architecture.md): graph reachability, zero-trust tool mediation, multi-agent isolation, and dynamic stress testing.
- [Vision and research roadmap](docs/vision-and-research-roadmap.md): phased scope inspired by the attached project concept, technology selection, and evaluation metrics.
- [Web authentication and runtime protection](docs/web-authentication-and-runtime-protection.md): incremental WebAuthn, session, cookie, CSRF, script-policy, sandbox, correlation, and response design.
- [Advanced mathematical security methods](docs/advanced-mathematical-security-methods.md): standardized Module-LWE readiness, bounded formal model checking, and information-theoretic telemetry metrics with explicit limitations.
- [ATPECP bounded mathematical system](docs/atpecp-mathematical-system.md): executable invariants for bounded risk, contractive graph propagation, budget feasibility, audit integrity, finite-state approval safety, and telemetry provenance.
- [Offline MFA posture audit](audits/README.md): authorized configuration review with weighted control coverage, scenario gates, defensive response targets, and explicit no-network boundaries.
- [Linux host security integration roadmap](docs/linux-host-security-integration.md): staged audit/eBPF visibility, cgroups/namespaces/seccomp, network policy, integrity evidence, and offline operation; distinguishes current controls from proposals.
- [Reference defensive lab pipeline](docs/reference-lab-pipeline.md): bounded JSONL ingestion, schema validation, explainable review candidates, and report-only evidence output.
- [Splunk detections](detections/splunk-queries.spl), [agentic-system Splunk detections](detections/agentic-splunk-queries.spl), and [Wazuh rules](detections/wazuh-local.xml): lab-only examples to validate against deployed versions.
- [Synthetic crypto telemetry](sample-logs/crypto-events.jsonl), [information-theory fixture](sample-logs/information-events.jsonl), [pipeline end-to-end fixture](sample-logs/lab-pipeline-events.jsonl), and [synthetic capability graph](sample-logs/agent-attack-graph.json).
- [Crypto risk analyzer](scripts/analyze_crypto_events.py), [graph guard](scripts/graph_guard.py), [dynamics stress simulator](scripts/dynamics_stress.py), [finite-state security model checker](scripts/verify_security_state_machine.py), and [information metrics tool](scripts/information_metrics.py).
- [Resource guardrail harness](scripts/resource_guardrails.py): bounded cgroup v2 tests for CPU quota, memory, and process-count enforcement under GRC-EXEC-01.
- [Local report-only pipeline](scripts/lab_pipeline.py): streaming event validation, correlation candidates, and input-hash evidence; it performs no enforcement.
- [ATPECP Defensive Kernel Lab](labs/atpecp_defensive_kernel_lab/README.md): executable user-space synthetic telemetry lab with bounded graph propagation, budgeted response heuristics, HMAC audit chaining, stress scenarios, and benchmarked tests.
- [Manual Docker CI workflow](.github/workflows/resource-guardrails.yml) and [runner/delegation setup](scripts/README.md#manual-cicd-execution-in-docker): restricted self-hosted execution with review approval.

Run the local demonstrations from the repository root:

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

Run the resource guardrail harness only beneath an explicitly delegated cgroup v2 parent whose `cpu`, `memory`, and `pids` controllers are already enabled for child groups. See [safe script instructions](scripts/README.md). The harness does not enable controllers, require root, or fall back to host-wide resource limits.

All example telemetry is synthetic. SPL and Wazuh rules are templates, not a deployed SIEM configuration. Test them in an isolated environment and do not use experimental scores to block production actions automatically.

See [SECURITY.md](SECURITY.md) for safe vulnerability reporting and [CONTRIBUTING.md](CONTRIBUTING.md) for
the test and review requirements. The resource-guardrail workflow is manual by design and requires a
reviewed, dedicated self-hosted runner; it is not a general-purpose GitHub-hosted CI job.
