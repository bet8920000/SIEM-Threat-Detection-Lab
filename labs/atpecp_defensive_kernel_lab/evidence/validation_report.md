# ATPECP Validation Report

Generated UTC: `2026-12-06T16:44:44.057790+00:00`

## Executive result

- Unit tests: `True`
- Detection cases: `10`
- Detection cases exactly matched: `10/10`
- Load invariants bounded: `True`
- Synthetic events processed: `230000`

## Detection matrix

| Signal | TP | FP | FN | TN | Precision | Recall |
|---|---:|---:|---:|---:|---:|---:|
| mass_file_change | 2 | 0 | 0 | 8 | 1.0 | 1.0 |
| auth_failure_burst | 2 | 0 | 0 | 8 | 1.0 | 1.0 |
| unusual_egress | 2 | 0 | 0 | 8 | 1.0 | 1.0 |
| unsigned_process | 2 | 0 | 0 | 8 | 1.0 | 1.0 |

## Load result

- Throughput: `509958.77 events/s`
- p50: `0.000449 s`
- p95: `0.00047 s`
- p99: `0.00048 s`

## Evidence and limitations

- All test events are synthetic and hand-labelled.
- False-positive and false-negative measurements apply only to this fixture and these thresholds.
- No production Wazuh or Splunk instance was contacted by this run.
- The integration files provide a controlled handoff; external SIEM validation requires an authorized instance, version capture, and reviewer approval.
- Scores are heuristics, not probabilities or proofs.
