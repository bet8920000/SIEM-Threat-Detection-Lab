# ATPECP Validation Report

Generated UTC: `2026-12-06T16:59:29.159565+00:00`

## Executive result

- Unit tests: `True`
- Detection cases: `10`
- Detection cases exactly matched: `10/10`
- Load invariants bounded: `True`
- Synthetic events processed: `230000`
- Contamination cases correctly classified: `6/6`

- Bounded formal invariants: `True`
- Finite-controller states checked: `45`

## Detection matrix

| Signal | TP | FP | FN | TN | Precision | Recall |
|---|---:|---:|---:|---:|---:|---:|
| mass_file_change | 2 | 0 | 0 | 8 | 1.0 | 1.0 |
| auth_failure_burst | 2 | 0 | 0 | 8 | 1.0 | 1.0 |
| unusual_egress | 2 | 0 | 0 | 8 | 1.0 | 1.0 |
| unsigned_process | 2 | 0 | 0 | 8 | 1.0 | 1.0 |

## Load result

- Throughput: `500905.05 events/s`
- p50: `0.000457 s`
- p95: `0.000479 s`
- p99: `0.000495 s`

## Contamination resilience

- Rejected malformed/replayed cases: `4`
- Schema-valid semantic blind spots: `schema_valid_semantic_poisoning`

## Evidence and limitations

- All test events are synthetic and hand-labelled.
- False-positive and false-negative measurements apply only to this fixture and these thresholds.
- No production Wazuh or Splunk instance was contacted by this run.
- The integration files provide a controlled handoff; external SIEM validation requires an authorized instance, version capture, and reviewer approval.
- A schema-valid semantic poisoning case is intentionally retained as a limitation: validation cannot infer ground truth from an untrusted sensor.
- Scores are heuristics, not probabilities or proofs.
- The formal checks are proofs only of the stated finite model and bounds; they do not solve P vs NP or the general Halting Problem.
