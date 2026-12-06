# Security policy

## Scope

This repository contains defensive research, synthetic fixtures, and report-only lab tooling. It is not a production security product, kernel module, or authorization to test systems you do not own or have explicit permission to assess.

## Reporting a vulnerability

Please do not publish exploit details in a public issue. Use GitHub's private vulnerability reporting for this repository if it is enabled. If private reporting is unavailable, open a minimal issue asking for a private contact channel and do not include secrets, payloads, or operational exploit steps.

Include:

- affected file, version, or commit;
- a concise description of the security impact;
- safe reproduction steps using only synthetic data or an isolated lab;
- mitigations or patches, if known.

Do not include credentials, personal data, production telemetry, or instructions for unauthorized access.

## Safety boundaries

The examples intentionally avoid real scanning, exploitation, credential access, privilege escalation, and automatic isolation. Resource-guardrail tests require an explicitly delegated, non-root cgroup v2 parent and a reviewed self-hosted runner. Do not run them with `sudo`, against production systems, or with untrusted commands.

Scores and detections are heuristics and review candidates. They are not proofs, calibrated probabilities, or a substitute for authorization, change control, monitoring, and rollback planning.
