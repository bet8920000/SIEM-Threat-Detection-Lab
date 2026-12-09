# Kali Shell practices

These Bash scripts provide a local, report-only workflow for the SIEM Threat Detection Lab. They use synthetic fixtures by default. No script scans a network, attempts authentication, changes host settings, modifies Wazuh rules, or sends events to Splunk.

For the full walkthrough and source links, see [Kali Linux Shell practices](../../docs/kali-shell-practices.md).

## Quick start

Run from the repository root:

```bash
workdir="$(mktemp -d "${TMPDIR:-/tmp}/siem-kali.XXXXXX")"
scripts/kali/preflight.sh
scripts/kali/run_local_practice.sh --output-dir "$workdir/run"
scripts/kali/test_practices.sh
```

The workflow writes only to the new `run` directory. Review the artifacts before sharing them. The temporary work directory remains in place for inspection.

## Scripts

| Script | Purpose |
|---|---|
| `preflight.sh` | Check Bash, required local utilities, and optional Wazuh/Splunk tools. |
| `generate_auth_fixture.sh` | Create fixed SSH text and JSONL fixtures, marked synthetic. |
| `triage_auth_log.sh` | Count selected SSH outcomes; print pseudonymous source labels, not raw addresses. |
| `triage_jsonl.sh` | Validate bounded JSONL and summarize event types and outcomes. |
| `splunk_export_summary.sh` | Summarize a local JSONL export from an authorized Splunk lab; no service connection. |
| `minimize_jsonl.sh` | Keep an explicit allowlist of fields from records marked `synthetic: true`. |
| `integrity_audit.sh` | Create or verify a local SHA-256 baseline without following symlinks. |
| `permissions_audit.sh` | Count risky permission bits in one explicit lab directory; no fixes are applied. |
| `journal_summary.sh` | Count local journald priorities for one allowlisted unit and bounded time window. |
| `host_snapshot.sh` | Write a private, limited host-posture report without usernames, addresses, or command lines. |
| `check_wazuh_rules.sh` | Check local Wazuh XML syntax and rule-ID uniqueness when `xmllint` is available. |
| `wazuh_logtest.sh` | Pass only the generated synthetic fixture to local `wazuh-logtest`. |
| `package_evidence.sh` | Package a bounded synthetic evidence directory with a SHA-256 sidecar. |
| `test_practices.sh` | Run offline regression checks in a temporary directory. |

## Local data boundaries

`journal_summary.sh` and `host_snapshot.sh` inspect local system information only when called explicitly. Both avoid printing raw log messages, usernames, hostnames, IP addresses, or command lines. The snapshot may still contain environment details, so review it before sharing.

`package_evidence.sh` accepts only JSON, JSONL, log, Markdown, text, and SHA-256 files. It rejects symbolic links, hidden files, secret-like filenames, and outputs that already exist. Its checksum helps detect later changes; it does not establish who created the evidence or prove immutable storage.

The Wazuh and Splunk integrations remain local analysis exercises. The Wazuh script invokes a local binary; the Splunk script parses a saved file. Neither contacts an API or transmits an event.
