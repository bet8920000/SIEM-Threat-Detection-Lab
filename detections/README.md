# Defensive detection catalog

The catalog uses normalized synthetic events without secrets. Each use case should document purpose, source, logic, positive and negative tests, false positives, GRC mapping, owner, and response. Queries and rules are templates; adapt and validate them before deployment.

| ID | Scenario | Initial implementation |
|---|---|---|
| DET-001 | Unapproved crypto use without an authorized change | SPL, Wazuh |
| DET-002 | PQC exposure combined with sensitive/long-lived data | SPL, Python |
| DET-003 | Protocol/algorithm drift outside change window | SPL |
| DET-004 | Low coverage or stale inventory | SPL, Wazuh |
| DET-005 | Expired or soon-to-expire certificate | SPL, Wazuh |
| DET-006 | Multiple weak signals for one asset | SPL; optional RBA |
| DET-007 | Expired, unapproved, or ownerless GRC exception | SPL |
| DET-008 | Evidence-batch integrity gap | Future design |
| DET-009 | Agent attempts a protected action outside policy | Graph guard, Splunk |
| DET-010 | Agent tool-call burst, denial surge, or unexpected egress | Dynamics simulation, Splunk |

Implementation files: [`splunk-queries.spl`](splunk-queries.spl), [`agentic-splunk-queries.spl`](agentic-splunk-queries.spl), [`wazuh-local.xml`](wazuh-local.xml), [`../scripts/analyze_crypto_events.py`](../scripts/analyze_crypto_events.py), [`../scripts/graph_guard.py`](../scripts/graph_guard.py), and [`../sample-logs/crypto-events.jsonl`](../sample-logs/crypto-events.jsonl).

Test Wazuh rules with `wazuh-logtest` for the installed version and validate SPL in your Splunk environment. Do not deploy experimental scores as automatic production blockers.
