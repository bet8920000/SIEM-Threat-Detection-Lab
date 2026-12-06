# SIEM integration gate

This directory contains a controlled handoff from the ATPECP validation report to a SIEM. The local run is end-to-end up to a normalized alert payload; it does not contact an external SIEM unless an operator explicitly supplies an authorized endpoint and uses the send flag.

## Local end-to-end path

```text
synthetic labelled events
  -> shield.classify_events
  -> detection matrix + validation_report.json
  -> normalized detection_metric events
  -> Splunk HEC dry-run or Wazuh logtest
```

Generate the report first:

```bash
cd labs/atpecp_defensive_kernel_lab
python3 validation/run_validation.py
python3 integrations/splunk/hec_sender.py evidence/validation_report.json
```

The default is `DRY_RUN`; it prints the normalized payload and performs no network I/O.

## Authorized Splunk test

Only against a Splunk instance you own or are explicitly authorized to test:

```bash
export SPLUNK_HEC_URL='https://splunk.example.test:8088/services/collector/event'
export SPLUNK_HEC_TOKEN='use-a-secret-manager-or-session-environment'
python3 integrations/splunk/hec_sender.py evidence/validation_report.json --send
```

Capture the Splunk version, index, sourcetype, TLS validation, HTTP response, and search result. Never commit the token or paste it into a report. The sender uses a 10-second timeout and sends only derived validation metrics, not raw commands, credentials, or host telemetry.

## Authorized Wazuh test

1. Review the IDs and fields against the deployed Wazuh version.
2. Copy `wazuh/atpecp-rules.xml` to the approved local rules location only after change approval.
3. Feed one line from the dry-run payload to `wazuh-logtest` in an isolated test window.
4. Record decoder/rule match, alert level, timestamp, Wazuh version, and a negative-control result.
5. Restart or reload only through the platform's approved change procedure.

This repository does not claim a real Wazuh/Splunk alert was observed because no authorized instance was connected during validation. A production claim requires the evidence above and a reviewer sign-off.
