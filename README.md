<div align="center">

<img src="assets/project-banner.svg" alt="SIEM Threat Detection Lab — defensive SOC banner" width="100%" />

# SIEM Threat Detection Lab

**Threat detection, SOC analysis, and explainable defensive evidence lab**

[![Lab status](https://img.shields.io/badge/LAB_STATUS-ACTIVE-22C55E?style=for-the-badge)](https://github.com/bet8920000/SIEM-Threat-Detection-Lab)
[![Telemetry](https://img.shields.io/badge/TELEMETRY-SYNTHETIC-F4C95D?style=for-the-badge)](sample-logs/README.md)
[![Focus](https://img.shields.io/badge/FOCUS-BLUE_TEAM%20%2F%20SOC-4B8DFF?style=for-the-badge)](detections/README.md)
[![Python](https://img.shields.io/badge/PYTHON-3.x-3776AB?style=for-the-badge&logo=python&logoColor=white)](scripts/README.md)

**Wazuh rules · Splunk SPL · synthetic JSONL · crypto posture · graph guard · report-only evidence**

</div>

> [!IMPORTANT]
> This repository is an isolated lab for authorized endpoints and synthetic telemetry. The included visual dashboards are **conceptual mockups**, not screenshots of a production SIEM platform. No coverage metrics, active integrations, or network results are claimed unless they appear in the code or fixtures.

## SOC visual overview

<img src="assets/soc-siem-dashboard.svg" alt="Conceptual SOC and SIEM posture dashboard with synthetic telemetry" width="100%" />

The project combines defensive patterns from **Wazuh** and **Splunk** to normalize events, document rules, generate review candidates, and maintain evidence references. Do not use experimental results to automatically block production actions.

### What this lab represents

- Detection and correlation of authentication, host, network, and cryptography events.
- Wazuh rules and SPL queries as templates that must be validated against the deployed version.
- Bounded JSONL fixtures with explicit `source` and `evidence_ref`, and no secrets or real data.
- Report-only analysis: the local pipeline does not enforce actions.
- Boundary controls that reduce unnecessary routes, require explicit approval, and limit blast radius.

## Architecture and network topology

<img src="assets/architecture-topology.svg" alt="Defensive lab architecture from authorized sources to review" width="100%" />

The documented architecture follows this flow:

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

See the [detailed architecture](docs/architecture.md) and the [agent-resilient architecture](docs/agent-resilient-architecture.md). Never expose administrative dashboards to the public Internet; use isolated networks, unique identities, short-lived credentials, and least privilege.

## Threat hunting console

<img src="assets/threat-hunting-console.svg" alt="Conceptual threat-hunting console over synthetic JSONL events" width="100%" />

The visual console reflects fields that appear in the repository fixtures, such as `event_type`, `outcome`, `source`, `host_id`, `timestamp`, and `evidence_ref`. The view does not simulate a remote query; it represents local analysis of controlled fixtures.

Reproducible example:

```bash
python3 scripts/lab_pipeline.py sample-logs/lab-pipeline-events.jsonl
python3 scripts/analyze_crypto_events.py sample-logs/crypto-events.jsonl
python3 scripts/information_metrics.py sample-logs/information-events.jsonl --x event_type --y outcome
```

## Threat detection evidence

These dashboards show the lab's operational chain using the data available in the repository. Authentication and integrity signals come from `sample-logs/lab-pipeline-events.jsonl`; cryptography validation and Wazuh rules come from their respective files.

### Simulated brute force: failed authentications

<img src="assets/brute-force-auth-detection.svg" alt="Detection of five synthetic failed authentications with finding F-0001" width="100%" />

The pipeline groups five `auth_failure` events for `principal-test-7` and generates candidate `F-0001` with rule `AUTH-FAILURE-BURST-01`. The output keeps `actions_executed: false` and the `report_only` mode.

### File Integrity Monitoring: observed modification

<img src="assets/file-integrity-monitoring.svg" alt="File Integrity Monitoring dashboard for synthetic event evt-008" width="100%" />

`evt-008` comes from `synthetic-integrity` and records `integrity_change` on `config-sim-1`. The pipeline converts it to `F-0004`, which requires owner review and independent verification.

### Suspicious network activity: analysis and correlation

<img src="assets/suspicious-network-correlation.svg" alt="SPL correlation flow for handshake anomalies and protocol drift" width="100%" />

The existing SPL query correlates `crypto_handshake` by `asset_id`, compares the current protocol with its baseline, and checks for `anomaly` or changes without `change_id`. The repository does not include a `crypto_handshake` fixture, so this dashboard represents the operational rule, not a network result.

### Detection validation

<img src="assets/detection-validation-panel.svg" alt="Validation dashboard with eight records, four findings, and Wazuh catalog" width="100%" />

The local run processed eight records, generated four review candidates, and took no actions. The Wazuh catalog documents rules `100501` through `100505`; validate each rule with `wazuh-logtest` on the deployed version before installing it.

## MITRE ATT&CK-oriented detection map

<img src="assets/mitre-attack-panel.svg" alt="Conceptual defensive mapping to MITRE ATT&CK" width="100%" />

The mapping provides vocabulary for analysis and documentation. It does not mean the lab has full coverage or live telemetry for every technique.

| ID | Defensive case | Current implementation |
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

Rules and queries are in [`detections/`](detections/), including [`splunk-queries.spl`](detections/splunk-queries.spl), [`agentic-splunk-queries.spl`](detections/agentic-splunk-queries.spl), and [`wazuh-local.xml`](detections/wazuh-local.xml). These are templates: test Wazuh rules with `wazuh-logtest` on the installed version and validate SPL in your Splunk environment.

## Incident investigation workflow

<img src="assets/incident-investigation-panel.svg" alt="Conceptual incident investigation workflow dashboard" width="100%" />

The review workflow is deliberately conservative:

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

The scripts produce explainable evidence and review reports; they do not include a mechanism to automatically block production. The [reference defensive lab pipeline](docs/reference-lab-pipeline.md) details schema validation, correlation, and input digest.

## Kali-style execution view

<img src="assets/kali-terminal.svg" alt="Conceptual Kali Linux terminal window with red, yellow, and green controls" width="100%" />

Main local commands:

The [Kali Shell practice guide](scripts/kali/README.md) covers local Bash log triage, integrity checks, permission review, and evidence packaging.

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

Run the resource-guardrails harness only under an explicitly delegated parent cgroup v2, with the `cpu`, `memory`, and `pids` controllers enabled for child groups. See the [script instructions](scripts/README.md). It does not enable controllers, require root, or apply global limits to the host.

## Repository modules

- [Technical blueprint](docs/technical-blueprint.md): SIEM/PQC event schema, cryptographic detections, equations, and safe commands.
- [IT GRC control matrix](docs/grc-control-matrix.md): illustrative controls, evidence, metrics, and ownership.
- [Agent-resilient architecture](docs/agent-resilient-architecture.md): reachability, zero-trust mediation, multi-agent isolation, and stress testing.
- [Vision and research roadmap](docs/vision-and-research-roadmap.md): phased scope, technology selection, and evaluation metrics.
- [Web authentication and runtime protection](docs/web-authentication-and-runtime-protection.md): incremental WebAuthn, sessions, cookies, CSRF, script policies, and correlation.
- [Advanced mathematical security methods](docs/advanced-mathematical-security-methods.md): Module-LWE readiness, bounded model checking, and telemetry metrics with explicit limitations.
- [ATPECP bounded mathematical system](docs/atpecp-mathematical-system.md): risk invariants, graph propagation, budget, auditing, and finite-state security.
- [Offline MFA posture audit](audits/README.md): authorized configuration review with weighted coverage, scenarios, and offline limitations.
- [Linux host security integration roadmap](docs/linux-host-security-integration.md): auditing/eBPF, cgroups/namespaces/seccomp, network policies, and integrity.
- [Reference defensive lab pipeline](docs/reference-lab-pipeline.md): bounded JSONL ingestion, validation, candidates, and report-only evidence.
- [Kali Linux Shell practices](docs/kali-shell-practices.md): safe local exercises, test workflow, and official Wazuh/Kali/Splunk documentation.
- [Dashboards README](dashboards/README.md): planned location for Wazuh/Splunk exports without secrets.
- [Sample logs README](sample-logs/README.md): scope and use of synthetic fixtures.

## Synthetic data boundary

Example data is identified by sources such as `synthetic_inventory`, `synthetic_pki`, `synthetic_auth`, `synthetic_ci_audit`, and `synthetic_asset_discovery`. The files [`sample-logs/crypto-events.jsonl`](sample-logs/crypto-events.jsonl), [`sample-logs/information-events.jsonl`](sample-logs/information-events.jsonl), [`sample-logs/lab-pipeline-events.jsonl`](sample-logs/lab-pipeline-events.jsonl), and [`sample-logs/agent-attack-graph.json`](sample-logs/agent-attack-graph.json) are lab fixtures.

Do not store credentials, secrets, sensitive internal addresses, or cryptographic material in prompts, logs, or fixtures. A hash alone does not prove who generated a record or that it was stored immutably; keep sensitive evidence in a controlled repository and reference `evidence_ref`.

## Validation and tests

```bash
python3 -m unittest discover -s tests -v
```

The suite covers boundary validation, duplicates, out-of-order timestamps, byte digests, expected fixture candidates, security model invariants, MFA auditing, and resource guardrails. It keeps lab runs reproducible and rejects unapproved inputs.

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

This project is for isolated labs, synthetic data, and systems that you own or are explicitly authorized to test. No design can guarantee that a system cannot be breached. The goal is to remove unnecessary routes, require authorization external to the model for every action, detect unsafe behavior, and limit the impact of a failure.

“Quantum” refers to cryptographic migration readiness, not detection of quantum computers. To report vulnerabilities, see [`SECURITY.md`](SECURITY.md); for contribution requirements, see [`CONTRIBUTING.md`](CONTRIBUTING.md). The resource-guardrails workflow is manual by design and requires a dedicated, reviewed self-hosted runner; it is not a general GitHub-hosted CI job.

<div align="center">

**Built for defensive research · synthetic telemetry · explainable SOC workflows**

</div>
