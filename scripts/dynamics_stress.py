#!/usr/bin/env python3
"""Stress-test a toy rate limiter with synthetic chaotic request pressure.

The logistic map is a teaching fixture, not an attack detector or production
controller. The script has no network access and changes no real system state.
"""
from __future__ import annotations
import argparse
import math


def simulate(steps: int, seed: float, cap: int, r: float = 3.99) -> tuple[float, int, int, float]:
    if steps < 1 or cap < 0 or not 0.0 < seed < 1.0 or not 3.57 < r <= 4.0:
        raise ValueError("require steps>=1, cap>=0, 0<seed<1, and 3.57<r<=4")
    x = seed
    lyapunov_sum = 0.0
    requests = accepted = max_window_accepts = 0
    window_requests = window_accepted = 0
    window_size = 10
    risk_state = 0.0
    for i in range(steps):
        x = r * x * (1.0 - x)
        derivative = abs(r * (1.0 - 2.0 * x))
        lyapunov_sum += math.log(max(derivative, 1e-12))
        requested = int(x > 0.70)
        requests += requested
        window_requests += requested
        if i % window_size == window_size - 1:
            window_accepted = min(window_requests, cap)
            accepted += window_accepted
            max_window_accepts = max(max_window_accepts, window_accepted)
            rejected = window_requests - window_accepted
            pressure = min(1.0, window_requests / max(1, cap)) if cap else float(window_requests > 0)
            risk_state = min(1.0, max(0.0, 0.8 * risk_state + 0.2 * pressure + 0.1 * float(rejected > 0)))
            window_requests = 0
    if window_requests:
        window_accepted = min(window_requests, cap)
        accepted += window_accepted
        max_window_accepts = max(max_window_accepts, window_accepted)
    return lyapunov_sum / steps, requests, accepted, risk_state


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--steps", type=int, default=200)
    parser.add_argument("--seed", type=float, default=0.1234567)
    parser.add_argument("--cap", type=int, default=4, help="maximum accepted calls per 10-step window")
    args = parser.parse_args()
    try:
        exponent, requested, accepted, risk = simulate(args.steps, args.seed, args.cap)
    except ValueError as exc:
        parser.error(str(exc))
    print(f"Synthetic requests: {requested}; accepted by bounded toy limiter: {accepted}")
    print(f"Finite-time logistic-map Lyapunov estimate: {exponent:.4f} per iteration")
    print(f"Toy bounded state indicator: {risk:.3f}")
    print("Interpretation: stress-fixture output only; not evidence of an attack or production stability proof.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
