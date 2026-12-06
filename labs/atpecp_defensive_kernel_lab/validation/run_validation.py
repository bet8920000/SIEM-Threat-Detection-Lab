#!/usr/bin/env python3
"""Run the complete local validation pack and emit a reviewable Markdown report."""
from __future__ import annotations

import json
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(Path(__file__).resolve().parent))
from detection_validation import evaluate
from load_validation import run as run_load
from contamination_validation import evaluate as evaluate_contamination
from formal_invariants import verify as verify_formal

EVIDENCE = ROOT / "evidence"


def run_tests() -> dict:
    proc = subprocess.run([sys.executable, "-m", "unittest", "discover", "-s", "tests", "-v"],
                          cwd=ROOT, capture_output=True, text=True)
    return {"returncode": proc.returncode, "stdout": proc.stdout, "stderr": proc.stderr}


def markdown(report: dict) -> str:
    detection = report["detection"]
    load = report["load"]
    contamination = report["contamination"]
    formal = report["formal"]
    lines = ["# ATPECP Validation Report", "", f"Generated UTC: `{report['generated_utc']}`", "",
             "## Executive result", "", f"- Unit tests: `{report['unit_tests']['returncode'] == 0}`",
             f"- Detection cases: `{detection['case_count']}`",
             f"- Detection cases exactly matched: `{sum(row['correct'] for row in detection['cases'])}/{detection['case_count']}`",
             f"- Load invariants bounded: `{load['invariants_bounded']}`",
             f"- Synthetic events processed: `{load['events_processed']}`",
             f"- Contamination cases correctly classified: `{sum(row['correct'] for row in contamination['results'])}/{contamination['case_count']}`", "",
             f"- Bounded formal invariants: `{formal['all_pass']}`",
             f"- Finite-controller states checked: `{formal['finite_state']['checked_states']}`", "",
             "## Detection matrix", "", "| Signal | TP | FP | FN | TN | Precision | Recall |", "|---|---:|---:|---:|---:|---:|---:|"]
    for signal, metrics in detection["by_signal"].items():
        lines.append(f"| {signal} | {metrics['tp']} | {metrics['fp']} | {metrics['fn']} | {metrics['tn']} | {metrics['precision']} | {metrics['recall']} |")
    lines += ["", "## Load result", "", f"- Throughput: `{load['throughput_events_per_second']} events/s`",
              f"- p50: `{load['latency_seconds']['p50']} s`",
              f"- p95: `{load['latency_seconds']['p95']} s`",
              f"- p99: `{load['latency_seconds']['p99']} s`", "",
              "## Contamination resilience", "",
              f"- Rejected malformed/replayed cases: `{contamination['rejected_contamination_cases']}`",
              f"- Schema-valid semantic blind spots: `{', '.join(contamination['schema_valid_blind_spots']) or 'none'}`", "",
              "## Evidence and limitations", "", "- All test events are synthetic and hand-labelled.",
              "- False-positive and false-negative measurements apply only to this fixture and these thresholds.",
              "- No production Wazuh or Splunk instance was contacted by this run.",
              "- The integration files provide a controlled handoff; external SIEM validation requires an authorized instance, version capture, and reviewer approval.",
              "- A schema-valid semantic poisoning case is intentionally retained as a limitation: validation cannot infer ground truth from an untrusted sensor.",
              "- Scores are heuristics, not probabilities or proofs.",
              "- The formal checks are proofs only of the stated finite model and bounds; they do not solve P vs NP or the general Halting Problem.", ""]
    return "\n".join(lines)


def main() -> int:
    EVIDENCE.mkdir(exist_ok=True)
    report = {"generated_utc": datetime.now(timezone.utc).isoformat(),
              "unit_tests": run_tests(), "detection": evaluate(), "load": run_load(),
              "contamination": evaluate_contamination(), "formal": verify_formal()}
    (EVIDENCE / "validation_report.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    (EVIDENCE / "validation_report.md").write_text(markdown(report), encoding="utf-8")
    print(markdown(report))
    return 0 if report["unit_tests"]["returncode"] == 0 and report["load"]["invariants_bounded"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
