#!/usr/bin/env python3
"""Model telemetry contamination safely; never touches a kernel or real endpoint."""
from __future__ import annotations

import copy
import json
import sys
import tempfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(REPO_ROOT))
from scripts.lab_pipeline import analyze, read_events  # noqa: E402


def baseline() -> list[dict]:
    return [{"event_id": f"evt-{i:02d}", "timestamp": f"2026-12-06T00:0{i}:00Z",
             "source": "synthetic-kernel-adapter", "host_id": "LAB-HOST-01",
             "event_type": "auth_failure", "outcome": "failure", "principal_ref": "pseudonym-1"}
            for i in range(5)]


def cases() -> list[dict]:
    clean = baseline()
    duplicate = clean + [copy.deepcopy(clean[-1])]
    unknown_field = copy.deepcopy(clean)
    unknown_field[2]["kernel_payload"] = "synthetic-only-placeholder"
    reordered = copy.deepcopy(clean)
    reordered[3]["timestamp"], reordered[4]["timestamp"] = reordered[4]["timestamp"], reordered[3]["timestamp"]
    oversized = copy.deepcopy(clean)
    oversized[1]["source_ref"] = "x" * 5000
    semantic_poison = copy.deepcopy(clean)
    semantic_poison[2]["event_type"] = "auth_success"
    semantic_poison[2]["outcome"] = "success"
    return [
        {"id": "clean_baseline", "events": clean, "expected": "accepted"},
        {"id": "duplicate_replay", "events": duplicate, "expected": "rejected"},
        {"id": "unknown_field_injection", "events": unknown_field, "expected": "rejected"},
        {"id": "timestamp_reordering", "events": reordered, "expected": "rejected"},
        {"id": "oversized_record", "events": oversized, "expected": "rejected"},
        {"id": "schema_valid_semantic_poisoning", "events": semantic_poison, "expected": "accepted_blind_spot"},
    ]


def run_case(case: dict) -> dict:
    with tempfile.TemporaryDirectory() as directory:
        path = Path(directory) / "events.jsonl"
        path.write_text("".join(json.dumps(event) + "\n" for event in case["events"]), encoding="utf-8")
        try:
            events = list(read_events(path))
            report = analyze(iter(events))
            return {"id": case["id"], "expected": case["expected"], "observed": "accepted",
                    "finding_count": len(report["findings"]),
                    "correct": case["expected"] in {"accepted", "accepted_blind_spot"},
                    "blind_spot": case["expected"] == "accepted_blind_spot" and not report["findings"]}
        except (OSError, UnicodeError, ValueError) as exc:
            return {"id": case["id"], "expected": case["expected"], "observed": "rejected",
                    "error_type": type(exc).__name__, "error": str(exc),
                    "correct": case["expected"] == "rejected", "blind_spot": False}


def evaluate() -> dict:
    results = [run_case(case) for case in cases()]
    return {"mode": "SYNTHETIC_CONTAMINATION_RESILIENCE", "case_count": len(results),
            "results": results, "rejected_contamination_cases": sum(
                result["observed"] == "rejected" for result in results),
            "schema_valid_blind_spots": [result["id"] for result in results if result["blind_spot"]],
            "safety_boundary": "synthetic records only; no kernel injection, privilege, network, or host mutation",
            "limitations": ["Schema validation cannot prove semantic truth when an attacker changes valid fields.",
                            "HMAC proves integrity of a key-controlled export, not truthfulness at the sensor.",
                            "A real kernel sensor requires separate eBPF/LSM review and least privilege."]}


if __name__ == "__main__":
    print(json.dumps(evaluate(), indent=2))
