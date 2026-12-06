#!/usr/bin/env python3
"""Bounded synthetic workers used only by resource_guardrails.py."""

from __future__ import annotations

import json
import math
import os
import subprocess
import sys
import time
from pathlib import Path


CGROUP_ROOT = Path(os.environ.get("SIEM_GUARDRAIL_CGROUP_FS_ROOT", "/sys/fs/cgroup")).resolve()
MAX_MEMORY_BYTES = 512 * 1024 * 1024
MAX_PIDS = 32


def bounded_cgroup_limits() -> tuple[int, int, int]:
    """Require this worker to be inside a tightly bounded cgroup v2 workload."""
    try:
        active_path = os.environ.get("SIEM_GUARDRAIL_ACTIVE_CGROUP")
        if not active_path:
            raise ValueError("missing supervisor-assigned cgroup path")
        cgroup = Path(active_path).resolve(strict=True)
        cgroup.relative_to(CGROUP_ROOT)
        member_pids = {int(item) for item in (cgroup / "cgroup.procs").read_text(encoding="ascii").split()}
        if os.getpid() not in member_pids:
            raise ValueError("worker is not a member of the assigned cgroup")
        cpu_quota, cpu_period = (int(part) for part in (cgroup / "cpu.max").read_text(encoding="ascii").split())
        memory_max = int((cgroup / "memory.max").read_text(encoding="ascii").strip())
        pids_max = int((cgroup / "pids.max").read_text(encoding="ascii").strip())
    except (OSError, ValueError, StopIteration, IndexError) as exc:
        raise SystemExit(f"refusing fixture: no readable bounded cgroup v2 limits: {exc}") from exc
    if not (1000 <= cpu_quota <= cpu_period <= 1_000_000):
        raise SystemExit("refusing fixture: CPU quota is unbounded or outside the safe test range")
    if not (64 * 1024 * 1024 <= memory_max <= MAX_MEMORY_BYTES):
        raise SystemExit("refusing fixture: memory.max is unbounded or outside the safe test range")
    if not (4 <= pids_max <= MAX_PIDS):
        raise SystemExit("refusing fixture: pids.max is unbounded or outside the safe test range")
    return cpu_quota, memory_max, pids_max


def wait_for_release() -> None:
    if sys.stdin.readline().strip() != "GO":
        raise SystemExit("worker did not receive supervisor release")


def emit(payload: dict[str, object]) -> None:
    print(json.dumps(payload, sort_keys=True), flush=True)


def cpu_idle(seconds: float) -> int:
    time.sleep(seconds)
    emit({"status": "ok", "mode": "cpu-idle", "requested_sleep_seconds": seconds})
    return 0


def cpu_busy(seconds: float) -> int:
    deadline = time.monotonic() + seconds
    value = 0
    while time.monotonic() < deadline:
        value = (value + 1) & 0xFFFF
    emit({"status": "ok", "mode": "cpu-busy", "iterations_mod_65536": value})
    return 0


def allocate_memory(amount: int, mode: str) -> int:
    chunks: list[bytearray] = []
    chunk_size = 1024 * 1024
    allocated = 0
    while allocated < amount:
        size = min(chunk_size, amount - allocated)
        chunk = bytearray(size)
        # Touch each page so the allocation is committed and charged to the cgroup.
        for offset in range(0, size, 4096):
            chunk[offset] = 1
        chunks.append(chunk)
        allocated += size
    emit({"status": "ok", "mode": mode, "allocated_bytes": allocated})
    return 0


def memory_below(amount: int) -> int:
    return allocate_memory(amount, "memory-below")


def memory_over(amount: int) -> int:
    # Deliberately exceed only the profile's capped memory.max inside the disposable cgroup.
    return allocate_memory(amount, "memory-over")


def process_count(attempts: int, child_sleep: float, expected_below: bool) -> int:
    child_code = f"import time; time.sleep({child_sleep!r})"
    children: list[subprocess.Popen[bytes]] = []
    denied = 0
    errors: list[str] = []
    for _ in range(attempts):
        try:
            child = subprocess.Popen(
                [sys.executable, "-I", "-c", child_code],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                close_fds=True,
            )
            children.append(child)
        except OSError as exc:
            denied += 1
            errors.append(exc.errno.__str__() if exc.errno is not None else type(exc).__name__)
    for child in children:
        try:
            child.wait(timeout=2.0)
        except subprocess.TimeoutExpired:
            child.kill()
            child.wait(timeout=1.0)
    emit({
        "status": "ok",
        "mode": "pids-below" if expected_below else "pids-over",
        "attempted": attempts,
        "created": len(children),
        "denied": denied,
        "denial_errno": errors,
    })
    return 0


def main() -> int:
    if len(sys.argv) < 3:
        raise SystemExit("usage: resource_guardrail_worker.py MODE ARG...")
    mode = sys.argv[1]
    wait_for_release()
    cpu_quota, memory_max, pids_max = bounded_cgroup_limits()
    if mode == "cpu-idle" and len(sys.argv) == 3:
        seconds = float(sys.argv[2])
        if math.isfinite(seconds) and 0.1 <= seconds <= 5.0:
            return cpu_idle(seconds)
    if mode == "cpu-busy" and len(sys.argv) == 3:
        seconds = float(sys.argv[2])
        if math.isfinite(seconds) and 0.5 <= seconds <= 5.0:
            return cpu_busy(seconds)
    if mode == "memory-below" and len(sys.argv) == 3:
        amount = int(sys.argv[2])
        if 1 <= amount <= memory_max - 32 * 1024 * 1024:
            return memory_below(amount)
    if mode == "memory-over" and len(sys.argv) == 3:
        amount = int(sys.argv[2])
        if memory_max < amount <= memory_max + 64 * 1024 * 1024:
            return memory_over(amount)
    if mode == "pids-below" and len(sys.argv) == 4:
        attempts = int(sys.argv[2])
        delay = float(sys.argv[3])
        if 1 <= attempts <= pids_max - 2 and math.isfinite(delay) and 0.2 <= delay <= 1.0:
            return process_count(attempts, delay, True)
    if mode == "pids-over" and len(sys.argv) == 4:
        attempts = int(sys.argv[2])
        delay = float(sys.argv[3])
        if pids_max < attempts <= pids_max + 2 and math.isfinite(delay) and 0.2 <= delay <= 1.0:
            return process_count(attempts, delay, False)
    raise SystemExit(f"refusing fixture: unsupported mode or out-of-range arguments; cpu_quota={cpu_quota}")


if __name__ == "__main__":
    raise SystemExit(main())
