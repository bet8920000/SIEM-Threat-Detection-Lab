# Offline MFA posture audit

`mfa_audit.py` is a non-invasive audit tool. It consumes an approved configuration export and computes a weighted control-coverage index. It does not connect to a target, scan ports, try credentials, exploit MFA, modify identity settings, or estimate a real attacker's time to compromise.

## Run the synthetic instance

```bash
python3 audits/mfa_audit.py audits/fixtures/mfa-lab.json \
  --output audits/mfa-lab-report.json
cat audits/mfa-lab-report.json
```

The fixture includes an authorization reference and synthetic control evidence. It intentionally contains gaps so the report demonstrates findings and defensive response targets.

## Mathematical model

For control `i`, let `w_i` be its reviewed importance weight and `x_i∈{0,1}` indicate whether the submitted evidence says it is implemented:

```text
coverage = 100 · Σ(w_i x_i) / Σw_i
```

This is a control-coverage heuristic, not a probability, a proof, or a time-to-compromise model. The report also evaluates explicit defensive scenarios and gives detection/containment planning targets. Those targets are operational objectives, not predictions of attacker success.

## Real authorized assessment gate

Before assessing a real identity provider, obtain written authorization and record:

- system owner, tenant/account, source IPs and test identities;
- exact dates, timezone, allowed methods and rate limits;
- exclusions such as recovery, lockout, social engineering, and production users;
- emergency contact and stop conditions;
- evidence retention and privacy requirements;
- rollback and incident-handling procedure.

Then export minimized configuration evidence through an approved read-only path, redact secrets and personal data, and run this tool offline. A separate authorized red-team engagement may test authentication flows under its rules of engagement; this repository does not automate credential attempts or MFA bypass.
