#!/usr/bin/env python3
"""Offline MFA posture auditor; it never connects to or probes a target."""
from __future__ import annotations

import argparse
import json
from pathlib import Path

CONTROLS = {
    "admin_phishing_resistant_mfa": (20, "critical", "Require FIDO2/WebAuthn or an equivalent phishing-resistant factor for administrators."),
    "user_mfa": (12, "high", "Require MFA for all users and document exceptions."),
    "recovery_protected": (12, "high", "Protect recovery flows with identity proofing, strong logging, and approval."),
    "session_max_hours": (10, "high", "Limit privileged sessions and require reauthentication for sensitive actions."),
    "login_rate_limit": (8, "medium", "Apply account-aware rate limits and lockout-resistant abuse controls."),
    "impossible_travel_detection": (8, "medium", "Correlate sign-in context and route anomalies for review."),
    "central_audit": (10, "high", "Centralize immutable authentication and administrative audit events."),
    "break_glass_segregated": (8, "high", "Separate, monitored emergency accounts and test recovery procedures."),
    "privileged_access_review": (7, "medium", "Review privileged membership and factor enrollment on a fixed cadence."),
    "device_binding": (5, "medium", "Bind sensitive sessions to approved devices or hardware-backed keys where appropriate."),
}


def audit(document: dict) -> dict:
    required = {"system", "environment", "authorization_ref", "controls"}
    missing = sorted(required - document.keys())
    if missing:
        raise ValueError(f"missing top-level fields: {missing}")
    if not document["authorization_ref"]:
        raise ValueError("authorization_ref must identify the approved audit scope")
    controls = document["controls"]
    if not isinstance(controls, dict):
        raise ValueError("controls must be an object")

    findings = []
    earned = 0
    total = sum(weight for weight, _, _ in CONTROLS.values())
    for name, (weight, severity, remediation) in CONTROLS.items():
        value = controls.get(name, False)
        if value is True:
            earned += weight
        else:
            findings.append({"control": name, "severity": severity, "weight": weight,
                             "status": "gap", "remediation": remediation})

    score = round(100 * earned / total, 1)
    scenarios = [
        {"scenario": "administrator_credential_exposure", "control_gate": "admin_phishing_resistant_mfa",
         "status": "mitigated" if controls.get("admin_phishing_resistant_mfa") else "requires_review"},
        {"scenario": "account_recovery_abuse", "control_gate": "recovery_protected",
         "status": "mitigated" if controls.get("recovery_protected") else "requires_review"},
        {"scenario": "session_reuse", "control_gate": "session_max_hours",
         "status": "mitigated" if controls.get("session_max_hours") else "requires_review"},
        {"scenario": "authentication_burst", "control_gate": "login_rate_limit",
         "status": "mitigated" if controls.get("login_rate_limit") else "requires_review"},
    ]
    return {
        "mode": "OFFLINE_AUTHORIZED_POSTURE_AUDIT",
        "system": document["system"],
        "environment": document["environment"],
        "authorization_ref": document["authorization_ref"],
        "mfa_posture_score": score,
        "score_interpretation": "heuristic control coverage index; not probability and not time-to-compromise",
        "findings": findings,
        "scenario_review": scenarios,
        "operational_targets": {
            "detection_target_minutes": 15 if controls.get("central_audit") else 5,
            "containment_target_minutes": 30,
            "note": "targets for defensive response planning, not predictions of attacker success",
        },
        "scope_boundary": [
            "No network connections, scans, credential tests, exploit attempts, or login attempts were made.",
            "The report is only as accurate as the supplied configuration evidence.",
            "A real assessment requires written authorization, scope, dates, contacts, and rules of engagement.",
        ],
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("input", type=Path)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    result = audit(json.loads(args.input.read_text(encoding="utf-8")))
    rendered = json.dumps(result, indent=2, sort_keys=True) + "\n"
    if args.output:
        args.output.write_text(rendered, encoding="utf-8")
    else:
        print(rendered, end="")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
