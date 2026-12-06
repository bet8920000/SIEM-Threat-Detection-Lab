# IT GRC control, evidence, and risk matrix

This is an illustrative mapping to NIST Cybersecurity Framework 2.0 outcomes. It is not a certification or a claim of compliance. Validate outcomes and mappings against the organization’s sector, jurisdiction, scope, and selected control baselines [1] [2].

## Control register

| Internal ID | Indicative CSF 2.0 outcome | Lab evidence | Metric / criterion | Owner | Status |
|---|---|---|---|---|---|
| GRC-GOV-01 | GV.PO, policy | Versioned crypto and AI-agent policy with approvals | Review quarterly and after material changes | GRC | Open |
| GRC-INV-01 | ID.AM, inventory | Assets, libraries, certificates, KMS metadata, agent identities, tools, graph edges | Coverage = recently inventoried in-scope assets / in-scope assets | Platform engineering | Open |
| GRC-RSK-01 | ID.RA, risk assessment | Explainable score, data lifetime, attack-path exposure, vendor risk | Every critical asset has an owner and treatment | IT risk | Open |
| GRC-PRT-01 | PR.DS, data security | Approved crypto policy, data classification, protected-resource rules | Unapproved crypto or access findings have a current exception or remediation | Crypto / PKI | Open |
| GRC-MON-01 | DE.CM, monitoring | Handshake, certificate, tool-call, policy-denial and graph-drift events | Source freshness and parse rate monitored | SOC | Open |
| GRC-ANL-01 | DE.AE, analysis | Wazuh/Splunk correlation, asset context, tested detections | Each detection has positive and negative tests | Detection engineering | Open |
| GRC-RESP-01 | RS.MA / RS.AN, indicative | Triage runbook, approval trail, evidence record | Escalation owner and response target defined | SOC / response | Open |
| GRC-SUP-01 | GV.SC, indicative | PQC and AI-supplier questionnaire, version and response date | Critical suppliers reviewed; exceptions expire | Procurement / GRC | Open |
| GRC-AI-01 | GV.PO / ID.RA / DE.CM, indicative | Agent identity registry, tool capability graph, approval and denial logs | 100% of privileged tool calls carry an external policy decision | AI platform security | Open |
| GRC-GRAPH-01 | ID.AM / PR.AA, indicative | Versioned capability graph and reachability test results | No unapproved path from an agent to a protected resource | Architecture / IAM | Open |
| GRC-IAM-WEB-01 | PR.AA, indicative | WebAuthn/MFA policy, relying-party validation tests, recovery and rate-limit design | Authentication and recovery paths have reviewed positive and negative tests | IAM / application security | Open |
| GRC-SESSION-01 | PR.AA / PR.DS, indicative | Session issuance, rotation, expiry, revocation, cookie policy, and audit evidence | Privilege changes rotate sessions; logout and revocation outcomes are verified | Application security | Open |
| GRC-WEB-POLICY-01 | PR.DS / DE.CM, indicative | CSRF tests, CSP policy and reports, dependency integrity metadata | Policy violations are triaged; enforced controls and report-only observations are distinguished | Product security | Open |
| GRC-EXEC-01 | PR.PS / DE.CM, indicative | Versioned sandbox profile; isolated boundary tests for wall-clock time, CPU, memory, and process-count limits; enforcement and audit records; [manual CI evidence artifacts](../.github/workflows/resource-guardrails.yml) | Every declared limit has a passing over-limit test and an in-limit control case; observed usage stays within the configured limit and documented measurement/termination tolerance; only the identified workload is affected | Platform security | Open |
| GRC-PQC-LWE-01 | PR.DS / GV.SC, indicative | Inventory of KEM algorithm, protocol, implementation/version, supplier, owner, data lifetime, errata review, and observed negotiation/interoperability evidence | In-scope key-establishment uses are classified as verified, legacy, hybrid, or unknown; no custom lattice cryptography is used operationally | Crypto / PKI | Open |
| GRC-FM-01 | PR.PS / GV.PO, indicative | Versioned finite-state response model, safety invariants, exhaustive state/transition counts, successful run, and unsafe-mutation counterexample | All declared finite-model invariants pass, and the deliberate bypass mutation is detected; deployment refinement remains separately evidenced | Security architecture | Open |
| GRC-INFO-01 | DE.AE / PR.DS, indicative | Versioned schema and aggregate entropy/mutual-information report with fields, time window, sample count, estimator, and privacy review | Metrics are descriptive and reproducible; sample limitations are documented; no metric alone triggers enforcement or labels an event malicious | Detection engineering / privacy | Open |
| GRC-HOST-01 | PR.PS / DE.CM, indicative | Kernel/runtime capability report, host telemetry source and ruleset version, cgroup/seccomp/LSM policy evidence where enabled, bounded positive/negative tests, audit and rollback evidence | Unsupported capabilities are recorded as `not_run`; no simulation is reported as enforcement; the target workload is constrained without affecting an unrelated sentinel | Platform security | Open |
| GRC-PIPE-01 | DE.CM / DE.AE, indicative | Versioned event contract, source-window reference/hash, parser and rule-pack versions, bounded ingest result, synthetic positive/negative tests, analyst review | Invalid/unknown fields, duplicate IDs, out-of-order events, and input-limit violations fail closed; findings remain candidates and `actions_executed` stays false | SIEM / detection engineering | Open |

Category identifiers are starting points. Consult the official CSF Core for exact wording and applicability. NIST’s informative references help relate outcomes to other frameworks; third-party mappings are not automatically NIST-endorsed [2].

These web and identity entries are proposed lab controls, not assertions that the controls are implemented or that the project is compliant. See the [web authentication and runtime protection design](web-authentication-and-runtime-protection.md) for scope, testing, and limitations.

The mathematical-security controls are also proposals, not implemented enterprise controls. See [advanced mathematical security methods](advanced-mathematical-security-methods.md) for bounded model-checking scope, information-metric caveats, and standardized Module-LWE migration boundaries. A model check is evidence about its abstract finite model only; a telemetry metric is not proof of compromise; a PQC inventory entry does not prove an algorithm was negotiated unless that result was observed.

GRC-HOST-01 is a proposed control, not a claim of eBPF, seccomp, LSM, nftables, or integrity-tool deployment. See the [Linux host security integration roadmap](linux-host-security-integration.md) for feature prerequisites and evidence gates.

For GRC-EXEC-01, retain the profile, test cases, raw measurements, enforcement outcome, and audit evidence described under [execution guardrail acceptance criteria](web-authentication-and-runtime-protection.md#execution-guardrail-acceptance-criteria). Do not mark the control effective solely because a sandbox was configured or a test process exited.

## Risk record

For every risk, retain `risk_id`, asset or service, threat, impact, qualitative likelihood, lab score, assumptions, owner, treatment, due date, approved exception, evidence, review date, and residual risk. Separate cryptographic exposure from observed compromise. The numerical lab score prioritizes review; it does not replace enterprise risk analysis or regulatory obligations.

For agent systems, also record principal/workload identity, enabled tools, permission scope, downstream identity, egress destinations, approval requirements, graph version, and whether delegated agents inherit a reduced capability set.

## Evidence and exceptions

Findings must be reconstructible from the source event, parser version, rule version, and policy version. Keep `evidence_ref` access-controlled with UTC time, source, and integrity metadata. Do not commit tokens, private keys, TLS secrets, sensitive internal certificates, or identifiable production logs.

An exception needs scope, rationale, approver, compensating controls, and expiry. Expired exceptions produce a GRC finding. Passing a synthetic test does not prove an enterprise control is implemented. An AI-generated recommendation is not an authorization decision.

## PQC and AI supplier review

Ask suppliers for a crypto inventory, supported algorithms and use cases, migration plan, interoperability and hybrid-mode evidence where relevant, PKI and firmware-signing strategy, long-life device support, library dependencies, performance constraints, errata/change process, contract support, and response date. For AI suppliers, additionally request tenant isolation, tool permission boundaries, logging, data retention, prompt-injection handling, independent policy enforcement, and incident notification evidence. CISA and partners published PQC vendor questions in November 2026 [3].

## References

[1]: https://www.nist.gov/cyberframework "NIST Cybersecurity Framework 2.0"
[2]: https://www.nist.gov/cyberframework/informative-references "NIST CSF 2.0 Informative References"
[3]: https://www.cisa.gov/resources-tools/resources/post-quantum-questions-ask-your-vendors "CISA post-quantum vendor questions"
[4]: https://csrc.nist.gov/pubs/fips/203/final "NIST FIPS 203 ML-KEM"
[5]: https://csrc.nist.gov/pubs/ir/8397/final "NIST IR 8397 developer verification guidance"
[6]: https://csrc.nist.gov/pubs/sp/800/90/b/final "NIST SP 800-90B entropy sources"
[7]: https://people.math.harvard.edu/~ctm/home/text/others/shannon/entropy/entropy.pdf "Claude Shannon A Mathematical Theory of Communication"
[8]: https://lamport.azurewebsites.net/pubs/yuanyu-model-checking.pdf "Yu and Lamport Model Checking TLA+ Specifications"
