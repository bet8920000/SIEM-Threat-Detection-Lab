# Lab architecture

## Scope

The lab is an isolated environment for authorized endpoints and synthetic telemetry. Wazuh agents collect endpoint telemetry and configuration evidence; Splunk receives normalized events for search, dashboards, and correlation. Splunk Enterprise Security risk-based alerting is optional. Never expose administration panels to the public Internet.

## Data flow

```text
Authorized sources / synthetic fixtures
  ├─ endpoints: configuration, file integrity, authentication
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

Wazuh Security Configuration Assessment evaluates endpoints against configuration policies; treat its result as one evidence source, not proof of certification [1]. Splunk Enterprise Security can aggregate intermediate findings by entity through risk-based alerting, but the SPL examples do not require ES/RBA [2].

## Security boundaries

Use isolated networks, unique workload identities, short-lived credentials, and least privilege. Keep secrets outside prompts, logs, sample data, and Git. A hash alone does not prove who produced a record or that it was stored immutably. Store sensitive evidence in a controlled evidence repository and reference it by `evidence_ref`.

## Post-quantum readiness

NIST FIPS 203 specifies ML-KEM for key establishment; FIPS 204 and 205 specify ML-DSA and SLH-DSA digital signatures. Check official publication pages and errata before selecting a particular implementation [3] [4] [5]. The migration plan starts with an inventory, data-sensitivity and lifetime prioritization, supplier dependencies, and interoperability tests [6].

## Agent-resilient architecture

The companion design in [`agent-resilient-architecture.md`](agent-resilient-architecture.md) models principals, tools, policy gates, data, and protected resources as a typed capability graph. Every tool call is authorized outside the model. Untrusted agents receive no standing credentials; high-impact actions require a separate approval path. Graph reachability tests verify that no path to protected resources exists without explicit authorization.

## References

[1]: https://documentation.wazuh.com/current/user-manual/capabilities/sec-config-assessment/index.html "Wazuh Security Configuration Assessment"
[2]: https://help.splunk.com/en/splunk-enterprise-security-8/user-guide/8.2/mission-control/analyze-risk-with-risk-based-alerting-in-splunk-enterprise-security "Splunk Enterprise Security risk-based alerting"
[3]: https://csrc.nist.gov/pubs/fips/203/final "NIST FIPS 203 ML-KEM"
[4]: https://csrc.nist.gov/pubs/fips/204/final "NIST FIPS 204 ML-DSA"
[5]: https://csrc.nist.gov/pubs/fips/205/final "NIST FIPS 205 SLH-DSA"
[6]: https://www.cisa.gov/resources-tools/resources/quantum-readiness-migration-post-quantum-cryptography "CISA NSA NIST quantum readiness migration"
