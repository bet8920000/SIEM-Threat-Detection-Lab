# Sample logs and graph fixtures

This directory is reserved for safe **synthetic** events and capability-graph fixtures used to test ingestion, detections, and access-path controls. Do not commit production logs, personal data, customer information, credentials, tokens, or key material.

For each fixture, document its origin, schema, purpose, and transformations. The crypto events, information-theory events, lab-pipeline events, and AI capability graph are synthetic; they do not represent real hosts, users, or organizations.

- `crypto-events.jsonl`: synthetic cryptographic inventory and handshake events.
- `information-events.jsonl`: small categorical event/outcome sample for entropy and mutual-information calculations.
- `lab-pipeline-events.jsonl`: normalized events for report-only end-to-end correlation tests.
- `agent-attack-graph.json`: illustrative capability graph for structural reachability checks.
