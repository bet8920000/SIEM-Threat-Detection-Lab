# ATPECP Defensive Kernel Lab

This is an executable **user-space defensive reference monitor** and synthetic attack-simulation lab.
It is not a Linux kernel, kernel module, eBPF program, or production endpoint agent. It does not attack,
scan, exploit, or modify a real system. The lab generates synthetic telemetry only.

## Requirements
- Python 3.10+
- Linux, Kali, macOS, or Windows
- No third-party packages

## Run
```bash
python3 -m unittest discover -s tests -v
python3 shield.py demo
python3 shield.py extreme-demo
python3 benchmark.py
python3 shield.py guard --timeout 1 -- python3 -c "while True: pass"
./validate_from_zero.sh
python3 validation/formal_invariants.py
```

## What is actually implemented
- Bounded weighted risk score (heuristic; not a calibrated probability).
- Dynamic graph risk propagation with bounded iterations.
- Greedy control selection under a response budget, minimizing a weighted objective:
  `J = alpha * residual_risk + beta * normalized_cost + gamma * service_disruption`.
- Correlation rules for synthetic mass file changes, authentication bursts, unusual egress and unsigned processes.
- HMAC-SHA256 chained audit records to detect tampering in an exported sequence.
- Bounded execution of an explicitly supplied lab process. A timeout kills its process group on POSIX.
- A deterministic five-host stress scenario with 200+ synthetic events, a cyclic graph, bounded propagation,
  budgeted controls and an HMAC audit chain.

## Extreme scenario: what it proves

`extreme-demo` increases volume and topology complexity without increasing real-world capability. It creates
synthetic telemetry for five lab hosts, correlates event bursts, propagates risk for a bounded number of
iterations, chooses controls under a budget, and verifies the exported audit chain. It does not open sockets,
alter files, change privileges, load eBPF/LSM, scan, exploit, or isolate a real endpoint. Its output includes
event count, host count, alert count, bounded risk values, and an explicit safety boundary.

## Measurement and CI

`benchmark.py` runs five deterministic iterations of the extreme scenario and reports minimum, mean,
and maximum times, along with the number of events and hosts and the audit validity. It does not impose
a fragile hardware threshold; it is intended for comparing regressions in the same environment. The workflow
`.github/workflows/atpecp.yml` runs compilation, unit tests, boundary validation, and the benchmark on every
change to this directory.

## Reproducible validation protocol

`validate_from_zero.sh` is designed to run as a regular user on Kali Linux. It removes local caches,
checks the Python version, compiles the modules, runs the test suite, evaluates labeled synthetic cases,
measures load, and creates evidence in `evidence/`. It requires neither third-party packages nor elevated privileges.

The detection matrix contains 10 cases: isolated positives, one composite positive, and negative controls
below each threshold. The reference run produced exactly matching results for all 10/10 cases,
with TP=2, FP=0, FN=0, and TN=8 for each signal. These figures describe only the fixture and its thresholds;
they are not a production rate.

The load test repeats the extreme scenario 1,000 times: 230,000 synthetic events, p50/p95/p99 percentiles,
throughput, and verification that propagation and auditing remain bounded. Times depend on the machine,
Python version, and scheduler; they are not an SLA.

### Safe adversarial instance

`validation/contamination_validation.py` models telemetry contamination without injecting anything into the kernel:
replay/duplicates, unauthorized fields, reordered timestamps, oversized records, and a semantic change that
remains valid under the schema. The first four cases must be rejected. The last is deliberately retained as a blind spot:
an untrusted sensor can produce syntactically valid but false data, and the parser cannot determine the truth on its own.
Defense requires signed provenance, independent sources, temporal invariants, sensor access controls, and human review.

This does not solve P vs NP or the Halting Problem. Kernel injection would not solve them either; it would only
compromise the environment and invalidate the evidence. The lab remains in user space, with synthetic telemetry
and bounded actions.

The full specification is in [`docs/atpecp-mathematical-system.md`](../../docs/atpecp-mathematical-system.md).
It defines the risk range, propagation contraction, budget feasibility, HMAC integrity, temporal supervision,
and finite approval model. The verifier explicitly prints what remains unproven.

## SIEM integration

`integrations/` contains the normalized handoff for Splunk HEC and test rules for Wazuh. The Splunk sender
runs in `DRY_RUN` by default and transmits only with `--send`, an explicit endpoint, and the token in an
environment variable. The Wazuh configuration must be validated with `wazuh-logtest` on the deployed version.

Local validation demonstrates the synthetic source → detector → normalized metric → SIEM payload flow. No real
Wazuh or Splunk alert is claimed until the gate is run against an authorized instance, its version is recorded,
the response is retained, and an independent review is completed. See
[`integrations/README.md`](integrations/README.md) for that procedure.

## Published evidence

- [`validation_report.md`](evidence/validation_report.md): readable report with matrix and load test.
- [`validation_report.json`](evidence/validation_report.json): structured results and limitations.
- [`terminal-validation.txt`](evidence/terminal-validation.txt): transcript of the from-zero run.
- [`splunk-hec-dry-run.json`](evidence/splunk-hec-dry-run.json): normalized payload without network transmission.

## Mathematics: honest limits
- P vs NP is not solved. The response planner is a greedy approximation to a combinatorial optimization problem.
- The Halting Problem is not solved. The process guard enforces a wall-clock bound on a process that this tool launches.
- Risk scores are heuristic ranking values, not probabilities or proofs.

## Safety
Do not run this with root privileges. Do not point it at production directories or untrusted commands.
The lab data is synthetic. Real kernel telemetry requires a separately reviewed eBPF/LSM implementation,
least privilege, signed policies, audit protections, and rollback planning.
