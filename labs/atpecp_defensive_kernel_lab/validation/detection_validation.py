#!/usr/bin/env python3
"""Evaluate ATPECP correlations against a small, explicit synthetic ground truth."""
from __future__ import annotations

import json
import sys
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import shield

SIGNALS = ("mass_file_change", "auth_failure_burst", "unusual_egress", "unsigned_process")


def _events(kind: str, count: int, **extra: object) -> list[dict]:
    return [{"host": "VALIDATION-HOST", "kind": kind, **extra} for _ in range(count)]


def cases() -> list[dict]:
    return [
        {"id": "positive_mass_file_change", "events": _events("file_change", 6), "expected": ["mass_file_change"]},
        {"id": "positive_auth_failure_burst", "events": _events("auth_failure", 6), "expected": ["auth_failure_burst"]},
        {"id": "positive_unusual_egress", "events": _events("network_connection", 3, rare_destination=True), "expected": ["unusual_egress"]},
        {"id": "positive_unsigned_process", "events": _events("process_start", 1, unsigned_binary=True), "expected": ["unsigned_process"]},
        {"id": "positive_composite", "events": (
            _events("file_change", 6) + _events("auth_failure", 6)
            + _events("network_connection", 3, rare_destination=True)
            + _events("process_start", 1, unsigned_binary=True)
        ), "expected": list(SIGNALS)},
        {"id": "negative_below_file_threshold", "events": _events("file_change", 4), "expected": []},
        {"id": "negative_below_auth_threshold", "events": _events("auth_failure", 4), "expected": []},
        {"id": "negative_below_network_threshold", "events": _events("network_connection", 2, rare_destination=True), "expected": []},
        {"id": "negative_signed_process", "events": _events("process_start", 1, unsigned_binary=False), "expected": []},
        {"id": "negative_benign_mix", "events": _events("file_change", 2) + _events("auth_success", 5), "expected": []},
    ]


def _observed(alerts: list[dict]) -> set[str]:
    found: set[str] = set()
    for alert in alerts:
        for indicator in alert.get("indicators", []):
            found.add(indicator.split(":", 1)[0])
    return found


def _metrics(expected: list[bool], observed: list[bool]) -> dict:
    matrix = Counter()
    for truth, prediction in zip(expected, observed):
        matrix[(truth, prediction)] += 1
    tp, fp = matrix[(True, True)], matrix[(False, True)]
    fn, tn = matrix[(True, False)], matrix[(False, False)]
    return {"tp": tp, "fp": fp, "fn": fn, "tn": tn,
            "precision": round(tp / (tp + fp), 4) if tp + fp else None,
            "recall": round(tp / (tp + fn), 4) if tp + fn else None}


def evaluate() -> dict:
    rows = []
    for case in cases():
        alerts = shield.classify_events(case["events"])
        expected = set(case["expected"])
        observed = _observed(alerts)
        rows.append({"case_id": case["id"], "expected": sorted(expected), "observed": sorted(observed),
                     "alert_emitted": bool(alerts), "correct": expected == observed})

    by_signal = {}
    for signal in SIGNALS:
        by_signal[signal] = _metrics([signal in set(row["expected"]) for row in rows],
                                     [signal in set(row["observed"]) for row in rows])
    case_metrics = _metrics([bool(row["expected"]) for row in rows], [row["alert_emitted"] for row in rows])
    return {"mode": "SYNTHETIC_GROUND_TRUTH", "case_count": len(rows), "signals": list(SIGNALS),
            "cases": rows, "by_signal": by_signal, "case_level": case_metrics,
            "limitations": ["Ground truth is hand-authored synthetic data.",
                            "Thresholds are not calibrated to a production baseline.",
                            "A negative-control result does not prove absence of a threat."]}


if __name__ == "__main__":
    output = evaluate()
    print(json.dumps(output, indent=2))
    Path(__file__).with_name("detection_validation_output.json").write_text(
        json.dumps(output, indent=2) + "\n", encoding="utf-8")
