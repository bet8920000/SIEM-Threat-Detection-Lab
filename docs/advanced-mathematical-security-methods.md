# Advanced Mathematical Security Methods

## Purpose and system boundary

This module adds three complementary research tracks to the lab: post-quantum cryptographic agility grounded in Module Learning With Errors (Module-LWE), finite-state verification of security-policy invariants, and information-theoretic summaries of minimized telemetry. Together they create a more layered defensive design; they do not make a system unbreakable, establish that an arbitrary program terminates, or replace an independently enforced authorization policy.

The operational path is deliberately ordered:

1. Collect synthetic or authorized telemetry with provenance and data minimization.
2. Normalize events and compute descriptive statistical or information-theoretic features.
3. Raise explainable investigation candidates; do not treat a score as proof of compromise.
4. Evaluate the proposed action at an independent policy-enforcement point.
5. Require an independently authorized approval for high-impact actions.
6. Execute only within an explicit workload boundary, record the enforcement result, and verify it before reporting an outcome.

Cryptographic inventory and migration status inform this flow but do not feed an experimental score into key generation, authentication, or authorization.

## Lattice cryptography and Module-LWE readiness

NIST FIPS 203 specifies ML-KEM, a key-encapsulation mechanism whose security is related to the computational difficulty of the Module Learning With Errors problem. NIST currently describes ML-KEM as believed secure against quantum-capable adversaries; this is a standards-based security expectation, not a proof that the scheme is unbreakable. FIPS 203 specifies ML-KEM-512, ML-KEM-768, and ML-KEM-1024. The NIST publication page also lists potential errata, so implementation and deployment decisions must review current errata, applicable protocol guidance, and organizational policy [1].

The project must not implement LWE, Module-LWE, lattice reduction, or a home-grown KEM for operational use. Use a maintained, reviewed, policy-approved cryptographic library or managed service that supports the applicable standardized profile. Record the algorithm, purpose, protocol, implementation and version, provider, negotiation evidence, interoperability result, owner, data-lifetime requirement, and migration state. Protect private keys and shared secrets; they must never enter telemetry or fixtures.

A defensive PQC readiness exercise should:

- Inventory public-key key-establishment uses and their dependencies, including services, certificates, firmware, suppliers, and long-lived data.
- Identify whether a connection actually negotiated the approved algorithm or hybrid profile; configuration intent alone is not evidence of negotiation.
- Test interoperability, failure behavior, performance, rollback, and key lifecycle in an isolated lab.
- Track unknown implementations as unknown, not PQC-ready, and use supplier evidence with an owner and review date.
- Re-check NIST publications and errata before baselining an implementation.

This is cryptographic-agility and risk-management work. It does not break or solve LWE and does not claim to predict when quantum computers will become capable of attacking any specific deployment.

## Finite-state formal checking

The repository includes `scripts/verify_security_state_machine.py`, a dependency-free exhaustive checker for a deliberately small response-controller model. Its finite state tracks request identity, policy allow, independent approver authorization, approval, action dispatch, verification of enforcement, audit persistence, and whether a “blocked” claim was made. It explores all reachable states under two initial modes: approval not required and approval required.

The model checks these safety invariants. Its `approver_authorized` flag abstracts both successful approver authentication and the required separation-of-duties check; it does not model principal identifiers or prove that the approver differs from the requester. A deployment must enforce and evidence that distinction independently.

- An action cannot be dispatched unless request identity is valid, policy allows it, and any required approval was granted.
- Approval cannot be granted without an authorized independent approver.
- An enforcement result cannot be verified before dispatch.
- A block claim cannot be made before both enforcement verification and audit recording.

Run the checker and its deliberate-bypass demonstration with:

```bash
python3 scripts/verify_security_state_machine.py
python3 scripts/verify_security_state_machine.py --inject-unsafe-dispatch
```

The first command should exhaust the model with no invariant violation. The second injects an intentionally unsafe dispatch transition and should return a counterexample trace with exit status `1`. The deliberate mutation is a negative control: if it is not detected, the checker or test has failed. A representative counterexample is:

```text
Initial state: identity_valid=false, policy_allowed=false, approval_granted=false
Mutant transition: dispatch_action
Violated invariant: dispatch_requires_valid_identity_policy_and_required_approval
```

This is bounded formal analysis of an abstract finite transition system, not verification of the Python application, kernel, SIEM, identity provider, or production deployment. The implementation must still be connected to the model through refinement arguments, code review, integration tests, and observed enforcement evidence. State-space growth can become exponential, and finite-state checking cannot establish unbounded liveness or prove correctness outside the modeled assumptions. The project does not solve P vs. NP and does not decide the Halting Problem. NIST IR 8397 recommends a complementary set of developer verification methods and explicitly does not claim to cover the totality of software verification [2].

For systems with concurrency, retries, failover, or distributed approvals, a later research phase may translate the reviewed design into a specification in a mature formal-methods tool such as TLA+ and check finite models. The model must state bounds and assumptions, preserve counterexample traces, and be reviewed independently; a model checker explores the model, not the deployment [3].

## Information-theoretic telemetry analysis

`H(X) = -Σ_x p(x) log₂ p(x)` measures empirical uncertainty in a categorical variable. For two variables, mutual information `I(X;Y) = H(X) + H(Y) - H(X,Y)` measures their empirical statistical dependence; conditional entropy is `H(Y|X) = H(X,Y) - H(X)`. The project script `scripts/information_metrics.py` computes these quantities from selected JSONL fields and emits aggregate values without listing category contents. It reads one finite JSONL file/window line-by-line, updating bounded counters rather than retaining all records; defaults are at most 10,000 records, 4,096 characters per line, and 256 characters per selected category. It reports at end-of-file. It is not a live tailing daemon or a distributed stream processor. The bundled fixture `sample-logs/information-events.jsonl` is synthetic.

The intended integration is: authorized host/network logs from journald, auditd, Wazuh, or an isolated sensor are minimized and normalized to JSONL; a scheduler or SIEM export partitions them into a documented finite time window; this script consumes that window and emits aggregate `H(event_type)`, `H(outcome)`, `H(event_type,outcome)`, `H(outcome|event_type)`, and mutual-information values; the SIEM stores the aggregate metric with its input-window reference and sample count. A production pipeline should keep the metric advisory, compare it with a versioned baseline, and require independent policy review before any response. The current repository implements the local JSONL analysis step only.

Run it with:

```bash
python3 scripts/information_metrics.py sample-logs/information-events.jsonl --x event_type --y outcome
```

These empirical plug-in estimates are descriptive. Small samples, changing category definitions, class imbalance, selection effects, correlated observations, and distribution drift can bias interpretation. Mutual information is not causation, and a high or low entropy value is not proof of maliciousness. Use a documented time window, stable schema, sufficient representative samples, held-out evaluation, and privacy review before using metrics to prioritize alerts. Keep raw event values out of reports unless an authorized investigation specifically requires them.

Do not confuse event-distribution Shannon entropy with the unpredictability of cryptographic secrets. NIST SP 800-90B addresses entropy sources used in random-bit generation and their validation; it is not a license to infer key strength from SIEM event entropy [4]. Any entropy-source claim for production keys belongs to the selected cryptographic provider and the applicable validation process.

## Evaluation and evidence

The existing synthetic controls remain open until evidence is collected in the relevant environment. For the formal model, retain the source/model revision, invariant list, number of reachable states, transition count, tool/runtime version, successful run, and the mutation counterexample. For information metrics, retain the fixture or authorized-data version, selected fields, time window, record count, schema version, estimator, and privacy review. For PQC readiness, retain inventory scope, approved standard/profile, provider version, observed negotiation or interoperability result, current errata review, and accountable owner.

A passing model check proves only the invariants of the checked finite model under its stated transitions and bounds. A computed information metric is only a summary of the sampled data. A configured or recommended response is not a blocked threat: claim containment only after enforcement was performed and the outcome was independently verified and recorded.

## References

[1]: https://csrc.nist.gov/pubs/fips/203/final "NIST FIPS 203 Module-Lattice-Based Key-Encapsulation Mechanism Standard"
[2]: https://csrc.nist.gov/pubs/ir/8397/final "NIST IR 8397 Guidelines on Minimum Standards for Developer Verification of Software"
[3]: https://lamport.azurewebsites.net/pubs/yuanyu-model-checking.pdf "Yu and Lamport Model Checking TLA+ Specifications"
[4]: https://csrc.nist.gov/pubs/sp/800/90/b/final "NIST SP 800-90B Recommendation for the Entropy Sources Used for Random Bit Generation"
[5]: https://people.math.harvard.edu/~ctm/home/text/others/shannon/entropy/entropy.pdf "Claude Shannon A Mathematical Theory of Communication"
