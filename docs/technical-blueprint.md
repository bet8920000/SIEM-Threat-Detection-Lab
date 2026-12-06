# Technical blueprint: SIEM, IT GRC, cryptographic telemetry, and resilience

## Purpose and boundaries

This lab combines Wazuh, Splunk, IT GRC, cryptographic monitoring, and post-quantum readiness. Its graph-security companion models autonomous AI agents as untrusted principals with narrowly scoped capabilities. No SIEM, graph model, chaos model, or control can promise that a system is impossible to penetrate. The goal is to remove unnecessary routes, mediate every operation, detect unsafe behavior, and reduce blast radius.

The “quantum” component is migration readiness, not detection of a quantum computer. NIST published FIPS 203 (ML-KEM for key establishment), FIPS 204 (ML-DSA signatures), and FIPS 205 (SLH-DSA signatures) on August 13, 2024. Check publication notes and errata before selecting implementations [1] [2] [3]. CISA, NSA, and NIST recommend a readiness roadmap, cryptographic inventory, and supplier engagement [4].

## Crypto telemetry schema

Use flat JSON fields for ease of ingestion. Required fields include `timestamp` (UTC ISO-8601), `event_type`, `asset_id`, `owner_team`, `environment`, `source`, `algorithm`, `crypto_use`, `protocol`, `protocol_version`, `pqc_status`, `approved`, `sensitivity`, `data_lifetime_norm`, `asset_criticality`, `inventory_confidence`, `vendor_dependency`, `anomaly`, `policy_id`, `policy_version`, `evidence_ref`, and `change_id`.

`pqc_status` is one of `pqc`, `legacy`, `hybrid`, `unknown`, or `not_applicable`. Do not mark a connection PQC-ready unless the deployed implementation and actual negotiation are verified. RSA/ECC public-key uses may require migration assessment; symmetric algorithms and hashes require different analysis and must not be labeled compromised solely by name. Do not collect private keys, shared secrets, decrypted payloads, or personal data.

Preserve source identity, parser version, and original timestamps. A local hash helps detect byte changes, but does not authenticate a source or prove immutable storage. Strong evidence requires access controls, authenticated transport, retention controls, and trusted signatures or attestations.

## Explainable crypto prioritization

For each asset, normalize `A,S,L,C,U,V,O ∈ [0,1]`:

- `A`: policy-based post-quantum exposure.
- `S`: data sensitivity.
- `L`: normalized required confidentiality lifetime.
- `C`: asset criticality.
- `U = 1 - inventory_confidence`: inventory uncertainty.
- `V`: supplier dependency that constrains migration.
- `O`: observed operational anomaly.

The initial lab score is:

```text
R = round(100 × (0.25A + 0.20S + 0.18L + 0.14C + 0.10U + 0.08V + 0.05O))
HNDL = A × S × L
```

`R` is a configurable triage index, not attack probability, CVSS, or a compliance score. `HNDL` highlights the “harvest now, decrypt later” combination. Owners must document weights, assumptions, approval, and calibration. Example bands (0–24 monitor, 25–49 complete evidence, 50–74 treatment plan, 75–100 priority review) are for this synthetic lab only. Do not use them to block production automatically.

### Robust change detection

For a per-asset time series `x_t`, calculate median `m` and `MAD = median(|x_t - m|)`. A robust candidate score is:

```text
z_robust = 0.6745 × (x_t - m) / MAD
```

Handle `MAD = 0` without division; use an absolute floor or expand the window. `|z_robust| > 3.5` is only an initial candidate threshold. Require enough samples, peer groups, and seasonal review. For persistent small shifts, use one-sided CUSUM:

```text
S_t = max(0, S_(t-1) + x_t - μ_0 - k)
raise candidate when S_t > h
```

Estimate `μ_0` from a reviewed baseline and calibrate `k,h` against false-alarm tolerance. Shannon entropy `H(X) = -Σ p_j log₂ p_j` can describe changes in algorithm/protocol mix; it is not a measure of key strength or proof of compromise. The [advanced mathematical security module](advanced-mathematical-security-methods.md) adds an empirical entropy and mutual-information analyzer for synthetic categorical telemetry and documents its sample and privacy limitations. Do not confuse event-distribution entropy with cryptographic entropy-source validation.

## Defensive use cases

1. Unapproved cryptographic configuration without a valid change record.
2. High post-quantum migration priority from sensitive data with long confidentiality lifetime.
3. Inventory coverage loss, stale source, or low-confidence discovery.
4. Algorithm or protocol drift outside an approved change window.
5. Expired certificates, near-expiry certificates, or failed rotation.
6. Missing/altered evidence batch, with source authentication investigated separately.
7. Several low-confidence signals aggregated for one asset or identity.
8. Expired GRC exception, overdue corrective action, or missing owner.
9. Agent tool-call denial bursts, privilege escalation attempts, unexpected egress, or unapproved protected-resource paths.

An anomaly is a reason to investigate, not proof of intrusion. Map each detection to an owner, policy, evidence reference, test fixture, and response procedure.

## Safe lab commands

Run only in the repository and on systems you own or are authorized to assess. Do not put credentials on a command line or collect private keys.

```bash
jq -e 'select((.timestamp|type)=="string" and (.asset_id|type)=="string" and (.event_type|type)=="string" and (.algorithm|type)=="string")' sample-logs/crypto-events.jsonl >/dev/null
sha256sum sample-logs/crypto-events.jsonl
python3 scripts/analyze_crypto_events.py sample-logs/crypto-events.jsonl
python3 scripts/graph_guard.py sample-logs/agent-attack-graph.json
python3 scripts/dynamics_stress.py
```

TLS inspection is limited to a host you own or a lab endpoint you are authorized to test; it shows one negotiated session, not every capability:

```bash
openssl s_client -connect lab.example.test:443 -servername lab.example.test -brief </dev/null
openssl x509 -in server-cert.pem -noout -subject -issuer -dates -serial -pubkey
```

Test Wazuh rules with `wazuh-logtest` for the exact deployed version before loading local rules. Validate SPL in the target Splunk version. The synthetic fixtures do not establish enterprise compliance.

## Success criteria

- At least 95% of valid synthetic events parse; required-field omissions are counted.
- Findings include source, policy/parser version, asset, score rationale, and evidence reference.
- Every detection has a positive test, a negative test, and a false-positive note.
- Authorized changes do not trigger unexplained drift findings.
- No unapproved graph path reaches a protected target in the sample architecture.
- Agent tool calls are independently authorized, scoped, logged, and rate-limited.
- The score is reproducible and its assumptions are documented by an owner.

## References

[1]: https://csrc.nist.gov/pubs/fips/203/final "NIST FIPS 203 ML-KEM"
[2]: https://csrc.nist.gov/pubs/fips/204/final "NIST FIPS 204 ML-DSA"
[3]: https://csrc.nist.gov/pubs/fips/205/final "NIST FIPS 205 SLH-DSA"
[4]: https://www.cisa.gov/resources-tools/resources/quantum-readiness-migration-post-quantum-cryptography "CISA NSA NIST quantum readiness migration"
