#!/usr/bin/env python3
"""Measure synthetic detection throughput without network or host-side actions."""
from __future__ import annotations

import json
import statistics
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import shield


def percentile(values: list[float], p: float) -> float:
    ordered = sorted(values)
    index = min(len(ordered) - 1, max(0, int(round((len(ordered) - 1) * p))))
    return ordered[index]


def run(iterations: int = 1000) -> dict:
    if not 1 <= iterations <= 100_000:
        raise ValueError("iterations must be between 1 and 100000")
    samples = []
    total_events = 0
    all_bounded = True
    for _ in range(iterations):
        started = time.perf_counter()
        result = shield.extreme_demo()
        elapsed = time.perf_counter() - started
        samples.append(elapsed)
        total_events += result["event_count"]
        all_bounded = all_bounded and result["audit_chain_valid"] and all(
            0 <= value <= 1 for value in result["propagated_graph_risk"].values())
    total_seconds = sum(samples)
    return {"mode": "SYNTHETIC_LOAD_ONLY", "iterations": iterations,
            "events_processed": total_events, "total_seconds": round(total_seconds, 6),
            "throughput_events_per_second": round(total_events / total_seconds, 2) if total_seconds else None,
            "latency_seconds": {"min": round(min(samples), 6), "mean": round(statistics.mean(samples), 6),
                                "p50": round(percentile(samples, 0.50), 6),
                                "p95": round(percentile(samples, 0.95), 6),
                                "p99": round(percentile(samples, 0.99), 6),
                                "max": round(max(samples), 6)},
            "invariants_bounded": all_bounded,
            "safety_boundary": "synthetic telemetry only; no network, filesystem, privilege, or kernel actions",
            "limitations": ["Results depend on CPU, Python version, and scheduler noise.",
                            "This is a functional load check, not a capacity promise."]}


if __name__ == "__main__":
    output = run()
    print(json.dumps(output, indent=2))
    Path(__file__).with_name("load_validation_output.json").write_text(
        json.dumps(output, indent=2) + "\n", encoding="utf-8")
