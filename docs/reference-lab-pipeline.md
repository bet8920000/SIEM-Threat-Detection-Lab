# Reference Defensive Lab Pipeline

## Scope

This module adds a local end-to-end demonstration connecting normalized security events to schema validation, explainable detection candidates, and an evidence-oriented JSON report. It is report-only: it does not connect to Wazuh or Splunk, block traffic, terminate processes, revoke accounts, or change host policy. Those real integrations require separate credentials, environment-specific authorization, and independent enforcement verification.

## Event flow

Use this staged flow:

1. Wazuh, Splunk, journald, auditd, or an authorized sensor exports only approved fields for one UTC time window.
2. An upstream adapter pseudonymizes identities and removes tokens, payloads, command lines, environment variables, and unrelated personal data.
3. The export is normalized to JSONL and sorted by UTC `timestamp`.
4. `scripts/lab_pipeline.py` reads the file incrementally, validates a strict field allowlist, rejects duplicate event IDs and out-of-order timestamps, and correlates a small versioned rule set.
5. The script writes a JSON report containing the input SHA-256, ruleset version, time bounds, aggregate event counts, candidate findings, event references, limitations, and explicit `actions_executed: false`.
6. `scripts/information_metrics.py` can separately summarize selected categorical fields in the same finite window. The entropy and mutual-information results are descriptive signals, not the policy decision.
7. An analyst reviews evidence. Any proposed action must go through the external policy-enforcement point, approval requirements, audit, and independently verified execution result described in the architecture documents.

## Event contract

Required fields are `event_id`, `timestamp` in ISO-8601 UTC, `source`, `host_id`, `event_type`, and `outcome`. Optional fields are `principal_ref`, `resource_ref`, `policy_decision`, `change_id`, `change_approved`, `source_ref`, and `severity`. Use pseudonymous references, not usernames, credentials, or arbitrary raw log messages. Unknown fields are rejected so secrets cannot accidentally flow through this reference parser.

Supported event types are `auth_failure`, `auth_success`, `privilege_change`, `agent_tool_allowed`, `agent_tool_denied`, `egress_observed`, `integrity_change`, and `resource_limit`. The fixture `sample-logs/lab-pipeline-events.jsonl` is synthetic and exercises a failure burst, policy-decision mismatch, unverified privilege change, and integrity-change review.

The parser caps input at 10,000 records and 4,096 bytes per line. Event identifiers and selected strings are capped at 256 characters. The authentication-failure rule counts within the supplied file/window; operators must partition logs upstream into a documented time window and set thresholds from reviewed baselines.

## Run and verify

From the repository root:

```bash
python3 scripts/lab_pipeline.py sample-logs/lab-pipeline-events.jsonl
python3 scripts/lab_pipeline.py sample-logs/lab-pipeline-events.jsonl --output /tmp/lab-report.json
python3 scripts/information_metrics.py sample-logs/lab-pipeline-events.jsonl --x event_type --y outcome
python3 -m unittest discover -s tests -v
```

The report candidates identify what needs analyst review. A synthetic test passing shows only that the specified fixture and current local rules behaved as expected; it does not show that a SIEM adapter, host sensor, firewall, or production controller works.

## Next integration gates

- Build one adapter at a time for a selected deployed Wazuh or Splunk version; retain source, parser version, query/rule version, timestamp semantics, and failure behavior.
- Validate against representative but minimized authorized events and a versioned synthetic negative-control set.
- Test window boundaries, duplicate/replayed records, late events, malformed input, event loss, and schema drift.
- Store reports in access-controlled, integrity-protected evidence storage with approved retention and deletion behavior.
- Keep the pipeline read-only until an external policy broker, identity, exact-payload approval, enforcement, rollback, and audit evidence have separate end-to-end tests.
