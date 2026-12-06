#!/usr/bin/env python3
"""Safely validate CPU, memory, and process-count limits in a delegated cgroup v2 subtree.

This runner never enables controllers, edits a parent cgroup, uses sudo, or accepts
arbitrary commands. It creates uniquely named child cgroups only beneath an
explicitly supplied, already-delegated parent and removes them after each case.
"""

from __future__ import annotations

import argparse
import getpass
import hashlib
import json
import os
import platform
import signal
import subprocess
import sys
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

CGROUP_ROOT = Path(os.environ.get("SIEM_GUARDRAIL_CGROUP_FS_ROOT", "/sys/fs/cgroup")).resolve()
HOST_CGROUP_ROOT = Path("/sys/fs/cgroup").resolve()
REPO_ROOT = Path(__file__).resolve().parents[1]
WORKER = Path(__file__).with_name("resource_guardrail_worker.py")
REQUIRED_CONTROLLERS = {"cpu", "memory", "pids"}
MAX_MEMORY_BYTES = 512 * 1024 * 1024
MAX_PIDS = 32
MAX_CASE_TIMEOUT_SECONDS = 30.0
MAX_REPETITIONS = 10


class GuardrailError(RuntimeError):
    """Raised when safe prerequisites or evidence requirements are not met."""


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def _finite_number(value: Any, name: str, minimum: float, maximum: float) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise GuardrailError(f"Profile field {name} must be a number.")
    number = float(value)
    if not minimum <= number <= maximum:
        raise GuardrailError(f"Profile field {name} must be in [{minimum}, {maximum}].")
    return number


def _integer(value: Any, name: str, minimum: int, maximum: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise GuardrailError(f"Profile field {name} must be an integer.")
    if not minimum <= value <= maximum:
        raise GuardrailError(f"Profile field {name} must be in [{minimum}, {maximum}].")
    return value


def load_profile(path: Path) -> dict[str, Any]:
    try:
        profile = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise GuardrailError(f"Cannot read profile: {exc}") from exc
    if not isinstance(profile, dict) or type(profile.get("schema_version")) is not int or profile.get("schema_version") != 1:
        raise GuardrailError("Profile must be a JSON object with schema_version 1.")

    required = {
        "cpu_quota_us", "cpu_period_us", "cpu_idle_seconds", "cpu_busy_seconds",
        "cpu_tolerance_seconds", "memory_max_bytes", "memory_below_bytes",
        "memory_overage_bytes", "pids_max", "pids_below_children",
        "child_sleep_seconds", "case_timeout_seconds", "repetitions", "poll_interval_ms",
    }
    missing = sorted(required - profile.keys())
    if missing:
        raise GuardrailError(f"Profile is missing fields: {', '.join(missing)}")

    profile["cpu_period_us"] = _integer(profile["cpu_period_us"], "cpu_period_us", 1000, 1_000_000)
    profile["cpu_quota_us"] = _integer(profile["cpu_quota_us"], "cpu_quota_us", 1000, profile["cpu_period_us"])
    profile["cpu_idle_seconds"] = _finite_number(profile["cpu_idle_seconds"], "cpu_idle_seconds", 0.1, 5.0)
    profile["cpu_busy_seconds"] = _finite_number(profile["cpu_busy_seconds"], "cpu_busy_seconds", 0.5, 5.0)
    profile["cpu_tolerance_seconds"] = _finite_number(profile["cpu_tolerance_seconds"], "cpu_tolerance_seconds", 0.01, 1.0)
    profile["memory_max_bytes"] = _integer(profile["memory_max_bytes"], "memory_max_bytes", 64 * 1024 * 1024, MAX_MEMORY_BYTES)
    profile["memory_below_bytes"] = _integer(profile["memory_below_bytes"], "memory_below_bytes", 1 * 1024 * 1024, profile["memory_max_bytes"] // 2)
    profile["memory_overage_bytes"] = _integer(profile["memory_overage_bytes"], "memory_overage_bytes", 1 * 1024 * 1024, 64 * 1024 * 1024)
    profile["pids_max"] = _integer(profile["pids_max"], "pids_max", 4, MAX_PIDS)
    profile["pids_below_children"] = _integer(profile["pids_below_children"], "pids_below_children", 1, profile["pids_max"] - 2)
    profile["child_sleep_seconds"] = _finite_number(profile["child_sleep_seconds"], "child_sleep_seconds", 0.2, 1.0)
    profile["case_timeout_seconds"] = _finite_number(profile["case_timeout_seconds"], "case_timeout_seconds", 3.0, MAX_CASE_TIMEOUT_SECONDS)
    profile["repetitions"] = _integer(profile["repetitions"], "repetitions", 3, MAX_REPETITIONS)
    profile["poll_interval_ms"] = _integer(profile["poll_interval_ms"], "poll_interval_ms", 5, 100)
    if profile["memory_below_bytes"] + 32 * 1024 * 1024 >= profile["memory_max_bytes"]:
        raise GuardrailError("memory_max_bytes must leave at least 32 MiB above memory_below_bytes for the worker runtime.")
    return profile


def parse_key_values(path: Path) -> dict[str, int]:
    values: dict[str, int] = {}
    for line in path.read_text(encoding="ascii").splitlines():
        fields = line.split()
        if len(fields) == 2:
            try:
                values[fields[0]] = int(fields[1])
            except ValueError:
                continue
    return values


def read_int(path: Path) -> int:
    return int(path.read_text(encoding="ascii").strip())


def preflight(parent_arg: Path) -> Path:
    if os.geteuid() == 0:
        raise GuardrailError("Refusing to run as root. Use a non-root account with an explicitly delegated cgroup v2 parent.")
    if not Path("/proc/self/cgroup").is_file() or "0::" not in Path("/proc/self/cgroup").read_text(encoding="ascii"):
        raise GuardrailError("The runner requires a unified cgroup v2 environment.")
    if not (CGROUP_ROOT / "cgroup.controllers").is_file():
        raise GuardrailError("The configured cgroup v2 filesystem root has no cgroup.controllers file.")
    try:
        parent = parent_arg.resolve(strict=True)
        parent.relative_to(CGROUP_ROOT)
    except (OSError, ValueError) as exc:
        raise GuardrailError("--cgroup-parent must resolve to an existing directory inside /sys/fs/cgroup.") from exc
    if parent == HOST_CGROUP_ROOT or (parent == CGROUP_ROOT and CGROUP_ROOT == HOST_CGROUP_ROOT) or not parent.is_dir():
        raise GuardrailError("Refusing to use the cgroup v2 mount root as the test parent.")
    if parent.stat().st_uid != os.geteuid() or not os.access(parent, os.W_OK | os.X_OK):
        raise GuardrailError("The selected cgroup parent must be owned by the current non-root user and be writable.")

    available = set((parent / "cgroup.controllers").read_text(encoding="ascii").split())
    enabled = set((parent / "cgroup.subtree_control").read_text(encoding="ascii").split())
    if not REQUIRED_CONTROLLERS <= available:
        missing = ", ".join(sorted(REQUIRED_CONTROLLERS - available))
        raise GuardrailError(f"The delegated parent does not expose required controllers: {missing}.")
    if not REQUIRED_CONTROLLERS <= enabled:
        missing = ", ".join(sorted(REQUIRED_CONTROLLERS - enabled))
        raise GuardrailError(f"Controllers are not already enabled for child groups: {missing}. The runner will not enable them.")
    return parent


class WorkloadCgroup:
    def __init__(self, parent: Path, profile: dict[str, Any], label: str):
        safe_label = "".join(ch if ch.isalnum() or ch in "-_." else "_" for ch in label)[:40]
        self.path = parent / f"siem-guardrail-{os.getpid()}-{uuid.uuid4().hex[:10]}-{safe_label}"
        self.profile = profile
        self.created = False

    def create(self) -> None:
        self.path.mkdir(mode=0o700)
        self.created = True
        required_files = [
            "cgroup.procs", "cgroup.kill", "cpu.max", "cpu.stat", "memory.max",
            "memory.current", "memory.peak", "memory.events", "pids.max", "pids.current", "pids.events",
        ]
        missing = [name for name in required_files if not (self.path / name).exists()]
        if missing:
            self.remove()
            raise GuardrailError(f"New cgroup lacks required enforcement/measurement files: {', '.join(missing)}")
        (self.path / "cpu.max").write_text(
            f"{self.profile['cpu_quota_us']} {self.profile['cpu_period_us']}\n", encoding="ascii"
        )
        (self.path / "memory.max").write_text(f"{self.profile['memory_max_bytes']}\n", encoding="ascii")
        swap_path = self.path / "memory.swap.max"
        if swap_path.exists():
            swap_path.write_text("0\n", encoding="ascii")
        (self.path / "pids.max").write_text(f"{self.profile['pids_max']}\n", encoding="ascii")
        oom_group = self.path / "memory.oom.group"
        if oom_group.exists():
            oom_group.write_text("1\n", encoding="ascii")

    def add_pid(self, pid: int) -> None:
        (self.path / "cgroup.procs").write_text(f"{pid}\n", encoding="ascii")

    def kill_all(self) -> None:
        if self.created and (self.path / "cgroup.kill").exists():
            (self.path / "cgroup.kill").write_text("1\n", encoding="ascii")

    def wait_empty(self, timeout: float = 3.0) -> bool:
        deadline = time.monotonic() + timeout
        events = self.path / "cgroup.events"
        while time.monotonic() < deadline:
            if events.exists() and "populated 0" in events.read_text(encoding="ascii"):
                return True
            time.sleep(0.02)
        return False

    def remove(self) -> None:
        if self.created:
            self.path.rmdir()
            self.created = False


def run_case(parent: Path, profile: dict[str, Any], name: str, mode: str, args: list[str]) -> dict[str, Any]:
    cg = WorkloadCgroup(parent, profile, name)
    result: dict[str, Any] = {
        "case": name,
        "mode": mode,
        "started_utc": utc_now(),
        "cgroup_name": cg.path.name,
        "limits": {
            "cpu_max": f"{profile['cpu_quota_us']} {profile['cpu_period_us']}",
            "memory_max_bytes": profile["memory_max_bytes"],
            "pids_max": profile["pids_max"],
        },
        "status": "fail",
        "assertions": [],
    }
    process: subprocess.Popen[str] | None = None
    case_started = time.monotonic()
    try:
        cg.create()
        before_cpu = parse_key_values(cg.path / "cpu.stat")
        before_mem_events = parse_key_values(cg.path / "memory.events")
        before_pids_events = parse_key_values(cg.path / "pids.events")
        command = [sys.executable, "-I", str(WORKER), mode, *args]
        worker_environment = os.environ.copy()
        worker_environment["SIEM_GUARDRAIL_ACTIVE_CGROUP"] = str(cg.path)
        process = subprocess.Popen(
            command,
            cwd=REPO_ROOT,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            close_fds=True,
            env=worker_environment,
        )
        cg.add_pid(process.pid)
        assert process.stdin is not None
        process.stdin.write("GO\n")
        process.stdin.flush()
        process.stdin.close()

        deadline = case_started + profile["case_timeout_seconds"]
        max_pids_seen = 0
        max_memory_sampled = 0
        timed_out = False
        while process.poll() is None:
            max_pids_seen = max(max_pids_seen, read_int(cg.path / "pids.current"))
            max_memory_sampled = max(max_memory_sampled, read_int(cg.path / "memory.current"))
            if time.monotonic() >= deadline:
                timed_out = True
                cg.kill_all()
                break
            time.sleep(profile["poll_interval_ms"] / 1000)
        try:
            stdout, stderr = process.communicate(timeout=profile["case_timeout_seconds"])
        except subprocess.TimeoutExpired:
            cg.kill_all()
            stdout, stderr = process.communicate(timeout=3)
            timed_out = True
        elapsed = time.monotonic() - case_started
        after_cpu = parse_key_values(cg.path / "cpu.stat")
        after_mem_events = parse_key_values(cg.path / "memory.events")
        after_pids_events = parse_key_values(cg.path / "pids.events")
        memory_peak = read_int(cg.path / "memory.peak")
        pids_current_after = read_int(cg.path / "pids.current")
        cpu_used_usec = max(0, after_cpu.get("usage_usec", 0) - before_cpu.get("usage_usec", 0))
        throttled_delta = max(0, after_cpu.get("nr_throttled", 0) - before_cpu.get("nr_throttled", 0))
        oom_kill_delta = max(0, after_mem_events.get("oom_kill", 0) - before_mem_events.get("oom_kill", 0))
        pids_max_delta = max(0, after_pids_events.get("max", 0) - before_pids_events.get("max", 0))
        try:
            worker_result = json.loads(stdout.strip().splitlines()[-1]) if stdout.strip() else None
        except (json.JSONDecodeError, IndexError):
            worker_result = None
        returncode = process.returncode
        signal_name = signal.Signals(-returncode).name if returncode is not None and returncode < 0 else None
        cpu_rate = profile["cpu_quota_us"] / profile["cpu_period_us"]
        cpu_allowance_usec = int((cpu_rate * elapsed + profile["cpu_tolerance_seconds"]) * 1_000_000)

        result.update({
            "ended_utc": utc_now(),
            "elapsed_seconds": round(elapsed, 6),
            "returncode": returncode,
            "signal": signal_name,
            "stdout_json": worker_result,
            "stderr_tail": stderr[-2000:],
            "measurements": {
                "cpu_usage_usec": cpu_used_usec,
                "cpu_average_rate": round(cpu_used_usec / max(elapsed * 1_000_000, 1), 6),
                "cpu_throttled_periods_delta": throttled_delta,
                "cpu_allowance_usec_with_tolerance": cpu_allowance_usec,
                "memory_peak_bytes": memory_peak,
                "memory_oom_kill_delta": oom_kill_delta,
                "pids_peak_sampled": max_pids_seen,
                "pids_current_after_exit": pids_current_after,
                "pids_max_events_delta": pids_max_delta,
            },
        })
        if timed_out:
            result["assertions"].append("FAIL: supervisor safety timeout expired")
        elif mode == "cpu-idle":
            ok = returncode == 0 and cpu_used_usec <= cpu_allowance_usec
            result["assertions"].append(("PASS" if ok else "FAIL") + ": in-limit CPU control completed within quota-derived allowance")
        elif mode == "cpu-busy":
            within_average_rate = cpu_used_usec <= cpu_allowance_usec
            throttled = throttled_delta > 0
            ok = returncode == 0 and within_average_rate and throttled
            result["assertions"].extend([
                ("PASS" if throttled else "FAIL") + ": cgroup CPU quota reported throttling",
                ("PASS" if within_average_rate else "FAIL") + ": measured CPU use stayed within quota plus documented tolerance",
            ])
        elif mode == "memory-below":
            ok = returncode == 0 and memory_peak < profile["memory_max_bytes"]
            result["assertions"].append(("PASS" if ok else "FAIL") + ": below-limit allocation completed under memory.max")
        elif mode == "memory-over":
            killed_by_memcg = returncode == -signal.SIGKILL and oom_kill_delta > 0
            ok = killed_by_memcg
            result["assertions"].append(("PASS" if ok else "FAIL") + ": over-limit allocation was killed by the memory cgroup")
        elif mode in {"pids-below", "pids-over"}:
            worker_ok = isinstance(worker_result, dict) and worker_result.get("status") == "ok"
            below_limit = max_pids_seen <= profile["pids_max"] and pids_current_after == 0
            if mode == "pids-below":
                expectation = worker_ok and worker_result.get("created") == profile["pids_below_children"] and worker_result.get("denied") == 0 and pids_max_delta == 0
                ok = returncode == 0 and expectation and below_limit
                result["assertions"].extend([
                    ("PASS" if expectation else "FAIL") + ": below-limit worker created the configured finite child count",
                    ("PASS" if below_limit else "FAIL") + ": process count stayed within cap and returned to zero",
                ])
            else:
                denied = worker_ok and worker_result.get("denied", 0) > 0
                ok = returncode == 0 and denied and pids_max_delta > 0 and below_limit
                result["assertions"].extend([
                    ("PASS" if denied and pids_max_delta > 0 else "FAIL") + ": excess child creation was denied at pids.max",
                    ("PASS" if below_limit else "FAIL") + ": observed process count stayed within cap and returned to zero",
                ])
        else:
            ok = False
            result["assertions"].append("FAIL: unknown test mode")
        result["status"] = "pass" if ok and all(item.startswith("PASS") for item in result["assertions"]) else "fail"
    except (OSError, GuardrailError, ValueError) as exc:
        result["ended_utc"] = utc_now()
        result["error"] = f"{type(exc).__name__}: {exc}"
    finally:
        try:
            cg.kill_all()
            if process is not None and process.poll() is None:
                process.wait(timeout=3)
            if cg.created:
                if not cg.wait_empty():
                    result["status"] = "fail"
                    result["cleanup_error"] = "Test cgroup did not become empty after cgroup.kill; inspect this uniquely named cgroup manually."
                else:
                    cg.remove()
        except (OSError, subprocess.TimeoutExpired) as exc:
            result["status"] = "fail"
            result["cleanup_error"] = f"{type(exc).__name__}: {exc}; cgroup={cg.path}"
    result.setdefault("ended_utc", utc_now())
    return result


def execute(parent: Path, profile: dict[str, Any], profile_path: Path) -> dict[str, Any]:
    run_id = uuid.uuid4().hex
    cases = [
        ("cpu-below", "cpu-idle", [str(profile["cpu_idle_seconds"])]),
        ("cpu-over", "cpu-busy", [str(profile["cpu_busy_seconds"])]),
        ("memory-below", "memory-below", [str(profile["memory_below_bytes"])]),
        ("memory-over", "memory-over", [str(profile["memory_max_bytes"] + profile["memory_overage_bytes"])]),
        ("processes-below", "pids-below", [str(profile["pids_below_children"]), str(profile["child_sleep_seconds"])]),
        ("processes-over", "pids-over", [str(profile["pids_max"] + 2), str(profile["child_sleep_seconds"])]),
    ]
    report: dict[str, Any] = {
        "schema_version": 1,
        "control_id": "GRC-EXEC-01",
        "run_id": run_id,
        "created_utc": utc_now(),
        "overall_status": "fail",
        "scope": "synthetic cgroup v2 tests for CPU quota, memory.max, and pids.max only; wall-clock enforcement is a supervisor watchdog, not a validated control here",
        "environment": {
            "python": sys.version.split()[0],
            "kernel": platform.release(),
            "platform": platform.platform(),
            "machine_class": platform.machine(),
            "effective_uid": os.geteuid(),
            "operator_or_ci_identity": os.environ.get("GITHUB_RUN_ID") or os.environ.get("CI_JOB_ID") or getpass.getuser(),
            "cgroup_parent_relative": str(parent.relative_to(CGROUP_ROOT)),
        },
        "profile": profile,
        "profile_sha256": sha256_file(profile_path),
        "worker_sha256": sha256_file(WORKER),
        "runner_sha256": sha256_file(Path(__file__).resolve()),
        "repetitions_required": profile["repetitions"],
        "cases": [],
    }
    for repetition in range(1, profile["repetitions"] + 1):
        for case_name, mode, args in cases:
            item = run_case(parent, profile, f"{case_name}-r{repetition}", mode, args)
            item["test_id"] = f"{run_id}-{case_name}-r{repetition}"
            item["repetition"] = repetition
            report["cases"].append(item)
    report["overall_status"] = "pass" if report["cases"] and all(case["status"] == "pass" for case in report["cases"]) else "fail"
    return report


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cgroup-parent", required=True, type=Path, help="Existing, user-owned cgroup v2 directory with cpu, memory, and pids already enabled for children")
    parser.add_argument("--profile", type=Path, default=REPO_ROOT / "config/resource-guardrail-profile.example.json")
    parser.add_argument("--output", type=Path, help="Optional JSON evidence report path; parent directory must already exist")
    args = parser.parse_args()

    try:
        profile_path = args.profile.resolve(strict=True)
        profile = load_profile(profile_path)
        parent = preflight(args.cgroup_parent)
        report = execute(parent, profile, profile_path)
        exit_code = 0 if report["overall_status"] == "pass" else 1
    except GuardrailError as exc:
        report = {
            "schema_version": 1,
            "control_id": "GRC-EXEC-01",
            "created_utc": utc_now(),
            "overall_status": "not_run",
            "reason": str(exc),
            "note": "No resource-limit test ran. This result is not evidence that any limit is enforced.",
        }
        exit_code = 2
    except (OSError, ValueError) as exc:
        report = {
            "schema_version": 1,
            "control_id": "GRC-EXEC-01",
            "created_utc": utc_now(),
            "overall_status": "not_run",
            "reason": f"{type(exc).__name__}: {exc}",
            "note": "No resource-limit test ran. This result is not evidence that any limit is enforced.",
        }
        exit_code = 2

    rendered = json.dumps(report, indent=2, sort_keys=True) + "\n"
    if args.output:
        output = args.output.expanduser().resolve()
        if not output.parent.is_dir():
            print("Evidence report parent directory must already exist.", file=sys.stderr)
            return 2
        try:
            fd = os.open(output, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as stream:
                stream.write(rendered)
        except FileExistsError:
            print(f"Refusing to overwrite existing evidence report: {output}", file=sys.stderr)
            return 2
        print(f"Evidence report written to {output}")
        print(f"Overall status: {report['overall_status']}")
    else:
        sys.stdout.write(rendered)
    return exit_code


if __name__ == "__main__":
    raise SystemExit(main())
