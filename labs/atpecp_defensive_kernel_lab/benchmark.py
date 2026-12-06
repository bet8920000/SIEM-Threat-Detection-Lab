#!/usr/bin/env python3
"""Small, deterministic performance check for the synthetic ATPECP lab."""
from __future__ import annotations

import json
import statistics
import time
from pathlib import Path

import shield


def run(iterations: int = 5) -> dict:
    if iterations < 1 or iterations > 100:
        raise ValueError("iterations must be between 1 and 100")
    samples = []
    result = None
    for _ in range(iterations):
        started = time.perf_counter()
        result = shield.extreme_demo()
        samples.append(time.perf_counter() - started)
    assert result is not None
    return {
        "mode": "BENCHMARK_SYNTHETIC_ONLY",
        "iterations": iterations,
        "event_count": result["event_count"],
        "host_count": result["host_count"],
        "audit_chain_valid": result["audit_chain_valid"],
        "seconds": {
            "min": round(min(samples), 6),
            "mean": round(statistics.mean(samples), 6),
            "max": round(max(samples), 6),
        },
        "safety_boundary": result["safety_boundary"],
    }


if __name__ == "__main__":
    output = run()
    print(json.dumps(output, indent=2))
    Path(__file__).with_name("benchmark_output.json").write_text(
        json.dumps(output, indent=2) + "\n", encoding="utf-8"
    )
