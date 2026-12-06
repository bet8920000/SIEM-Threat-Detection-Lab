# SIEM Threat Detection Lab

A defensive lab combining **Wazuh + Splunk**, cryptographic monitoring, **IT GRC**, post-quantum readiness, and graph-based containment of autonomous AI agents. Its distinguishing feature is a traceable inventory of algorithms, protocols, certificates, dependencies, permissions, and agent-to-resource paths, paired with explainable risk prioritization.

> **Safety and scope:** this project is for isolated labs, synthetic data, and systems you own or are explicitly authorized to assess. No design can promise that a system is impossible to penetrate. The objective is to remove unnecessary paths, constrain every action, detect unsafe behavior, and limit blast radius. “Quantum” refers to cryptographic migration readiness, not detection of quantum computers.

## Project modules

- [Technical blueprint](docs/technical-blueprint.md): SIEM/PQC event schema, crypto detections, equations, and safe commands.
- [IT GRC control matrix](docs/grc-control-matrix.md): illustrative control mapping, evidence, metrics, and ownership.
- [Agent-resilient architecture](docs/agent-resilient-architecture.md): graph reachability, zero-trust tool mediation, multi-agent isolation, and dynamic stress testing.
- [Vision and research roadmap](docs/vision-and-research-roadmap.md): phased scope inspired by the attached project concept, technology selection, and evaluation metrics.
- [Web authentication and runtime protection](docs/web-authentication-and-runtime-protection.md): incremental WebAuthn, session, cookie, CSRF, script-policy, sandbox, correlation, and response design.
- [Splunk detections](detections/splunk-queries.spl), [agentic-system Splunk detections](detections/agentic-splunk-queries.spl), and [Wazuh rules](detections/wazuh-local.xml): lab-only examples to validate against deployed versions.
- [Synthetic crypto telemetry](sample-logs/crypto-events.jsonl) and [synthetic capability graph](sample-logs/agent-attack-graph.json).
- [Crypto risk analyzer](scripts/analyze_crypto_events.py), [graph guard](scripts/graph_guard.py), and [dynamics stress simulator](scripts/dynamics_stress.py).
- [Resource guardrail harness](scripts/resource_guardrails.py): bounded cgroup v2 tests for CPU quota, memory, and process-count enforcement under GRC-EXEC-01.
- [Manual Docker CI workflow](.github/workflows/resource-guardrails.yml) and [runner/delegation setup](scripts/README.md#manual-cicd-execution-in-docker): restricted self-hosted execution with review approval.

Run the local demonstrations from the repository root:

```bash
python3 scripts/analyze_crypto_events.py sample-logs/crypto-events.jsonl
python3 scripts/graph_guard.py sample-logs/agent-attack-graph.json
python3 scripts/dynamics_stress.py
python3 -m unittest discover -s tests -v
```

Run the resource guardrail harness only beneath an explicitly delegated cgroup v2 parent whose `cpu`, `memory`, and `pids` controllers are already enabled for child groups. See [safe script instructions](scripts/README.md). The harness does not enable controllers, require root, or fall back to host-wide resource limits.

All example telemetry is synthetic. SPL and Wazuh rules are templates, not a deployed SIEM configuration. Test them in an isolated environment and do not use experimental scores to block production actions automatically.
