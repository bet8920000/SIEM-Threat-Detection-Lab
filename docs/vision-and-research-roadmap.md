# Project Vision and Research Roadmap

## Vision

Build a modular, mathematically informed defensive security platform that observes authorized infrastructure, explains risk, constrains autonomous agents, and supports safe response and recovery. The platform combines Wazuh and Splunk with a temporal capability graph, cryptographic inventory, IT GRC evidence, network-behavior analysis, and offline-capable workflows.

The system is designed for measurable resilience, not invulnerability. It should make unauthorized paths difficult to establish, limit lateral movement and privilege scope, preserve useful evidence, and recover when individual components fail or become compromised. No AI model, graph metric, dynamical system, cryptographic standard, or control can guarantee absolute security.

## Research principles

- **Authorization first:** work only with systems, packets, identities, and data that the operator owns or is explicitly authorized to assess.
- **Defense before autonomy:** begin with observation, detection, explanation, and recommendations. Any action that changes identity, policy, production state, or external communication requires an independently enforced policy and, where consequential, human approval.
- **Evidence over model claims:** record source, parser/rule version, time, confidence, and explanation. A model-generated answer is not evidence that an action is safe or authorized.
- **No proprietary cryptography:** use established, reviewed implementations and standards. Keep mathematical experiments separate from operational cryptographic mechanisms.
- **Selective technology:** add a component only when a measurable requirement justifies it. Do not add an ML framework, packet toolkit, database, or API service just because it appears on a proposed stack list.
- **Privacy by design:** prefer flow metadata and synthetic fixtures. Do not collect secrets, private keys, or decrypted payloads for this lab.

## Integrated platform model

### 1. Observability and authorized network intelligence

Start with synthetic events and host telemetry already supported by the project. Later, add authorized metadata from Zeek or Suricata in a deliberately isolated network. Normalize DNS, TCP/IP, HTTP/TLS, flow, latency, and connection summaries into a common event contract. Capture the smallest amount of information needed for detection. Do not default to packet payload retention.

The intelligence engine should produce hypotheses with contributing events and confidence bounds. It should correlate suspicious relationships between identities, endpoints, destinations, and tools without treating any single deviation as proof of an attack. Keep the data source and the analyst's interpretation separate.

### 2. Temporal graph intelligence

Model infrastructure and permissions as a sequence of typed graphs `G_t = (V_t, E_t)`. Nodes can represent assets, workload identities, services, agents, tools, datasets, and control owners. Edges represent observed communication, dependency, delegation, or an explicitly authorized capability. An observed network connection is not automatically an authorization edge.

Track graph deltas over time: new dependencies, newly reachable assets, expanded verbs, longer credential lifetimes, new peer-agent links, and changed egress. Calculate paths to protected assets, policy-enforcement-point bypasses, articulation points, and cut sets. Use a graph engine such as NetworkX only if the graph size or algorithm needs justify the dependency; the current lab checker remains dependency-free and easier to audit.

A risk prioritization can combine impact-weighted reachability with evidence quality:

```text
Exposure(a) = Σ_k impact(k) × I[an unapproved path from a to k exists]
GraphDrift_t = weighted_new_edges + weighted_scope_expansion + weighted_new_egress
```

These are architecture indicators, not universal threat probabilities. Preserve the path that caused a score so a reviewer can explain it.

### 3. Dynamical systems and statistical analysis

Treat network and agent behavior as time series, with a baseline segmented by service, owner, deployment, and time window. Begin with robust statistics such as median/MAD, EWMA, and CUSUM. Evaluate precision, recall, false-positive rate, false-negative rate, and detection delay on labeled synthetic or authorized test data.

Chaos theory belongs in this project as a **stress-testing and sensitivity-analysis tool**. A deterministic chaotic sequence can produce varied synthetic request intensity to test queue bounds and rate limits. A positive Lyapunov estimate describes sensitivity in that toy dynamical model; it does not establish that traffic is malicious or that a production system is unstable. Validate proposed early-warning features against historical behavior and multiple independent evidence sources.

For probabilistic fusion, keep threat likelihood, impact, evidence quality, and confidence as distinct fields. A Bayesian estimate `P(H|E)` is meaningful only when priors and likelihoods are defined and calibrated against representative observations. Correlated alerts cannot be multiplied as though they were independent. Until validated, use labeled ordinal tiers or an explainable triage index rather than presenting a number as a probability.

### 4. Mathematical assurance and information analysis

Use three separate research layers: cryptographic agility around standardized Module-LWE-based ML-KEM rather than custom lattice cryptography; exhaustive finite-state checking of explicitly bounded policy and response invariants; and information-theoretic summaries such as event entropy and mutual information for minimized telemetry. The first informs crypto inventory and migration, the second checks a simplified abstract control model, and the third describes sampled distributions. None independently authorizes actions or proves an attack. See [advanced mathematical security methods](advanced-mathematical-security-methods.md) for prototype commands, assumptions, evidence requirements, and sources.

### 5. Optimization and containment

Research constrained optimization for segmentation and response planning. A candidate objective can minimize operational cost plus impact-weighted residual reachability, subject to availability, latency, ownership, and approved change-window constraints. A graph cut can suggest candidate edges to remove, but it must not directly rewrite firewall rules or access policies. Present alternatives, affected dependencies, rollback steps, and an owner-approved change plan.

Containment should be staged: preserve evidence, restrict one workload identity or endpoint, revoke its short-lived capabilities, isolate the smallest justified scope, and verify business continuity. Every response action needs explicit policy, audit record, rollback, emergency override, and a dry-run mode. Keep automatic low-impact actions separate from high-impact actions requiring approval.

### 6. Cryptographic security and post-quantum migration

Continue the current cryptographic inventory and migration-prioritization work. Use standard algorithms through reviewed libraries and key-management services. NIST standardized ML-KEM in FIPS 203 for key establishment, ML-DSA in FIPS 204, and SLH-DSA in FIPS 205 for digital signatures; consult each official publication and its current errata before selecting implementations [1] [2] [3]. CISA, NSA, and NIST recommend a migration roadmap, cryptographic inventory, and supplier engagement [4].

Record algorithm, purpose, protocol, implementation/library, key or parameter profile when safely available, certificate validity, owner, data lifetime, vendor dependency, policy approval, and verified PQC status. Do not label symmetric encryption or hash algorithms as “broken” just because public-key migration is needed. Never invent production cryptography. Keep experimental constructions out of operational paths until independently reviewed.

### 7. GRC, resilience, and offline operation

Tie detection outputs to owners, policies, exception expiry, evidence references, and remediation tickets. Use NIST CSF 2.0 as a high-level outcomes framework and validate specific mappings to the organization’s chosen regulatory or contractual baseline [5]. Extend later to an applicable NIST SP 800-53 baseline and organization-approved ISO/IEC 27001 or ISO 22301 mapping; this repository does not claim certification.

Design an offline-capable mode as a later phase: a local security node, distributed collectors, encrypted authenticated synchronization, local policy and threat-data snapshots, bounded offline queues, duplicate-safe replay, and recovery-tested backups. Essential monitoring and local containment should continue during a WAN outage. Radio interfaces are out of scope unless a specific lawful, authorized use case and safety review justify them.

### 8. Linux host enforcement and integrity

Stage Linux-native controls after the telemetry contract and test boundary are established. Reuse the existing cgroup v2 resource harness as a test component, then evaluate authorized journald/auditd collection, read-only eBPF observation, namespaces and seccomp for workload isolation, and LSM policy only on supported lab kernels. Add Zeek/Suricata metadata and nftables changes only with explicit scope, approval, audit evidence, and rollback. Evaluate signed configuration, IMA/EVM, Secure Boot, and TPM attestation only where the target platform supports them. The [Linux host security integration roadmap](linux-host-security-integration.md) specifies the evidence gates; none of these proposed components is represented as deployed unless independently tested.

### 9. Integrated event pipeline

The repository now includes a local report-only pipeline that streams one bounded JSONL time window, validates a strict normalized event contract, correlates a small synthetic rule set, and emits a report with rule version, event references, input hash, and explicit no-action status. It is suitable for repeatable contract and end-to-end fixture tests. It is not yet a Wazuh/Splunk connector or production SIEM deployment. Build source-specific adapters only against an authorized, version-pinned target and preserve parser provenance and failure behavior; see [the reference pipeline design](reference-lab-pipeline.md).

## Phased development plan

| Phase | Deliverable | Exit evidence |
|---|---|---|
| 1. Core secure lab | Isolated development environment, threat model, asset inventory schema, secret-handling rules | Reproducible setup and no public admin exposure |
| 2. Telemetry baseline | Synthetic and authorized host/network metadata normalized to a versioned schema | Parse coverage, field-quality report, source ownership |
| 3. Temporal graph engine | Graph snapshots, capability edges, reachability checks, drift report | Positive and negative graph tests; no unapproved path in the reference graph |
| 4. Dynamics and statistics | Baseline, MAD/EWMA/CUSUM, synthetic chaos stress harness | Labeled precision/recall and bounded queue/rate test results |
| 5. Threat correlation | Explainable multi-signal hypotheses with evidence lineage | Analyst can reproduce every feature and threshold |
| 6. Zero trust and crypto agility | Per-workload identities, policy broker, crypto inventory, migration plan | Deny-by-default, revocation and policy-drift tests |
| 7. Controlled defensive response | Dry-run containment, approval gates, rollback, evidence preservation | Tabletop exercise with approved and denied scenarios |
| 8. Offline/distributed mode | Local operation, encrypted sync, queue replay, backup recovery | WAN-loss and reconnection exercise without event loss or duplicate action |
| 9. AI adversarial-resilience testing | Prompt-injection and tool-abuse fixtures, supply-chain review, isolation checks | No unauthorized tool path; all tests synthetic or authorized |
| 10. GRC and independent validation | Control/evidence map, continuity plan, independent architecture review | Findings tracked to closure; exceptions have owner and expiry |
| 11. Mathematical assurance prototypes | Module-LWE migration inventory, bounded response-state model checking, information-theoretic telemetry summaries | Approved implementation inventory and errata review; invariants pass with a mutation test that detects bypass; metrics documented as descriptive and privacy-reviewed |
| 12. Linux host security integration | Authorized host event schema, capability-aware eBPF study, workload isolation, integrity evidence | Kernel/runtime prerequisites recorded; each control has isolated positive/negative tests, verified enforcement, audit, non-interference, and recovery evidence |
| 13. SIEM source adapters and pipeline integration | Versioned Wazuh/Splunk adapters and authorized host/network source mappings | Source-specific contract tests, bounded replay/late-event tests, parse coverage, preserved evidence lineage, and independent read-only validation |

Phases are ordered by dependencies, not calendar commitments. Do not proceed to automated response or broad distributed deployment until identity, authorization, logging, rollback, and recovery are demonstrated.

The web-authentication and runtime-protection work is a cross-cutting implementation track, not a shortcut around these gates. Follow its incremental design for WebAuthn, sessions, cookie/CSRF policy, CSP/SRI/Trusted Types, bounded execution, explainable correlation, and verified response in [the dedicated module](web-authentication-and-runtime-protection.md). Keep authentication cryptography established and independently reviewed; experimental complexity and anomaly methods must not decide identity or authorization.

## Technology selection

The current core remains Python, Wazuh, Splunk, JSON/JSONL, and simple local test fixtures. Consider additions only against a written requirement:

- **NetworkX:** larger or more complex graph algorithms after the reference graph model is stable.
- **NumPy/SciPy/scikit-learn/PyTorch:** only when a reproducible, labeled data set and baseline justify statistical or ML complexity. Prefer interpretable baselines first.
- **Zeek/Suricata:** authorized network metadata in an isolated lab, with capture scope and retention documented.
- **SQLite/PostgreSQL:** persistence once volume, concurrency, access-control, and retention needs are defined.
- **FastAPI:** an internal API only after workload identity, authentication, authorization, input validation, rate limiting, and audit behavior are specified.
- **WebAuthn/passkeys:** use a maintained implementation and validate relying-party/origin boundaries; do not reimplement the protocol.
- **Docker:** isolated services with pinned images, minimal privileges, read-only filesystems where practical, and no unnecessary host mounts.
- **Scapy or packet-level tooling:** only for controlled lab fixtures or explicitly authorized analysis; do not use it for reconnaissance against third-party networks.
- **Kali Linux:** not required for the defensive platform. A separate controlled test image may be used only for approved defensive validation.

## Evaluation scorecard

Measure, at minimum:

- Detection precision/recall and false-positive/false-negative rates on a versioned labeled fixture set.
- Detection latency and response-decision latency.
- Percentage of telemetry sources with fresh, owner-attributed inventory.
- Number of unapproved agent-to-tool and agent-to-protected-resource paths; target zero in the declared reference graph.
- Containment effectiveness and blast radius in simulated incidents.
- Service availability during agent, SIEM, policy-broker, and Internet outages.
- Recovery time objective (RTO) and recovery point objective (RPO) demonstrated in exercises.
- Percentage of high-impact actions with exact-payload approval, audit, and tested rollback.
- Evidence completeness and exceptions past expiry.

Report the test set, denominator, time window, and uncertainty with every metric. Do not compare detection scores across different data sets without explaining the change in baseline.

## Project deliverable boundary

The repository currently contains design documents, synthetic crypto, information-theory, and integrated-pipeline events, sample Wazuh/Splunk rules, a report-only JSONL pipeline, crypto and information-metric scripts, a graph reachability checker, a toy nonlinear stress simulator, a bounded abstract response-state checker, and cgroup v2 test code. It does **not** yet deploy source-specific Wazuh/Splunk connectors, a kernel sensor/eBPF program, LSM/seccomp policy, nftables enforcement, IMA/EVM integrity measurement, Secure Boot/TPM attestation workflow, full network sensor, adaptive ML model, distributed offline service, production response controller, or production cryptographic provider. The model checker verifies only its finite abstract model; information metrics and pipeline findings are descriptive/candidate-only; the PQC track is inventory and migration guidance. Deployment requires environment-specific authorization, engineering, and independent validation.

## References

[1]: https://csrc.nist.gov/pubs/fips/203/final "NIST FIPS 203 ML-KEM"
[2]: https://csrc.nist.gov/pubs/fips/204/final "NIST FIPS 204 ML-DSA"
[3]: https://csrc.nist.gov/pubs/fips/205/final "NIST FIPS 205 SLH-DSA"
[4]: https://www.cisa.gov/resources-tools/resources/quantum-readiness-migration-post-quantum-cryptography "CISA NSA NIST quantum readiness migration"
[5]: https://www.nist.gov/cyberframework "NIST Cybersecurity Framework 2.0"
