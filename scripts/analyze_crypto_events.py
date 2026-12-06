#!/usr/bin/env python3
"""Explainable lab-only prioritization for synthetic crypto telemetry.

This score is a triage index, not probability of compromise, CVSS, or compliance.
No network access, external packages, or secret material are used.
"""
from __future__ import annotations
import argparse
import json
import sys
from pathlib import Path

WEIGHTS = {
    "quantum_exposure": 0.25,
    "sensitivity": 0.20,
    "data_lifetime_norm": 0.18,
    "asset_criticality": 0.14,
    "inventory_uncertainty": 0.10,
    "vendor_dependency": 0.08,
    "anomaly": 0.05,
}
REQUIRED = ("timestamp", "event_type", "asset_id", "algorithm", "pqc_status")


def normalized(value: object, key: str, line_no: int) -> float:
    try:
        number = float(value)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"line {line_no}: {key} must be a number in [0,1]") from exc
    if not 0.0 <= number <= 1.0:
        raise ValueError(f"line {line_no}: {key} must be in [0,1]")
    return number


def score(record: dict, line_no: int) -> tuple[float, dict[str, float]]:
    missing = [key for key in REQUIRED if key not in record]
    if missing:
        raise ValueError(f"line {line_no}: missing required fields: {', '.join(missing)}")
    values = {
        "quantum_exposure": normalized(record.get("quantum_exposure", 0), "quantum_exposure", line_no),
        "sensitivity": normalized(record.get("sensitivity", 0), "sensitivity", line_no),
        "data_lifetime_norm": normalized(record.get("data_lifetime_norm", 0), "data_lifetime_norm", line_no),
        "asset_criticality": normalized(record.get("asset_criticality", 0), "asset_criticality", line_no),
        "inventory_uncertainty": 1.0 - normalized(record.get("inventory_confidence", 0), "inventory_confidence", line_no),
        "vendor_dependency": normalized(record.get("vendor_dependency", 0), "vendor_dependency", line_no),
        "anomaly": normalized(record.get("anomaly", 0), "anomaly", line_no),
    }
    weighted = {key: WEIGHTS[key] * value for key, value in values.items()}
    return round(100 * sum(weighted.values()), 1), weighted


def band(value: float) -> str:
    if value >= 75:
        return "prioridad alta"
    if value >= 50:
        return "plan de tratamiento"
    if value >= 25:
        return "completar evidencia"
    return "observar"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("jsonl", type=Path, help="archivo JSONL de telemetría sintética")
    args = parser.parse_args()
    rows = []
    try:
        with args.jsonl.open(encoding="utf-8") as handle:
            for line_no, raw in enumerate(handle, 1):
                if not raw.strip():
                    continue
                record = json.loads(raw)
                value, components = score(record, line_no)
                rows.append((value, record, components))
    except (OSError, json.JSONDecodeError, ValueError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    for value, record, components in sorted(rows, key=lambda row: row[0], reverse=True):
        details = " ".join(f"{key}={part:.3f}" for key, part in components.items())
        print(f"{value:5.1f}/100 | {band(value):22} | {record['asset_id']} | "
              f"{record['algorithm']} ({record['pqc_status']}) | {details}")
    print("Nota: índice de priorización de laboratorio; no es probabilidad ni certificación.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
