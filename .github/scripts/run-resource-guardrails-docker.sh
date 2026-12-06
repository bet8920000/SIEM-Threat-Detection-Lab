#!/usr/bin/env bash
set -Eeuo pipefail

fail() {
  local reason="$1"
  printf 'CI preflight failed: %s\n' "$reason" >&2
  if [[ -n "${REPORT_PATH:-}" && ! -e "$REPORT_PATH" ]]; then
    cat >"$REPORT_PATH" <<'JSON'
{
  "schema_version": 1,
  "control_id": "GRC-EXEC-01",
  "overall_status": "not_run",
  "note": "CI preflight failed; no resource-limit test ran. This is not evidence of enforcement."
}
JSON
    chmod 600 "$REPORT_PATH"
  fi
  exit 2
}

if [[ "$(id -u)" -eq 0 ]]; then
  fail "Do not run this workflow wrapper as root."
fi
: "${GUARDRAIL_CGROUP_PARENT:?Set GUARDRAIL_CGROUP_PARENT to a dedicated, pre-delegated cgroup v2 directory.}"
: "${GUARDRAIL_EVIDENCE_DIR:?Set GUARDRAIL_EVIDENCE_DIR to a unique runner-temporary directory.}"
: "${GITHUB_WORKSPACE:?Run this script from a GitHub Actions checkout.}"

if [[ -e "$GUARDRAIL_EVIDENCE_DIR" ]]; then
  fail "Evidence directory already exists; refusing to reuse or overwrite it."
fi
mkdir -m 700 -p "$GUARDRAIL_EVIDENCE_DIR"
REPORT_PATH="$GUARDRAIL_EVIDENCE_DIR/resource-guardrail-evidence.json"

command -v docker >/dev/null 2>&1 || fail "Docker CLI is unavailable."
command -v python3 >/dev/null 2>&1 || fail "Python 3 is required for the read-only cgroup preflight."
docker info >/dev/null 2>&1 || fail "Docker daemon is unavailable to this runner."

exit_code=0
python3 - "$GUARDRAIL_CGROUP_PARENT" "$GUARDRAIL_EVIDENCE_DIR/cgroup-boundary.json" <<'PY' || exit_code=$?
import os
import json
import sys
from pathlib import Path

root = Path("/sys/fs/cgroup").resolve()
try:
    parent = Path(sys.argv[1]).resolve(strict=True)
    parent.relative_to(root)
except (OSError, ValueError) as exc:
    print(f"GUARDRAIL_CGROUP_PARENT must be an existing directory beneath /sys/fs/cgroup: {exc}", file=sys.stderr)
    raise SystemExit(2)

if parent == root or not parent.is_dir():
    print("Refusing the cgroup mount root; supply a dedicated delegated subtree.", file=sys.stderr)
    raise SystemExit(2)
if parent.stat().st_uid != os.geteuid() or not os.access(parent, os.W_OK | os.X_OK):
    print("The delegated subtree must be owned and writable by the non-root runner account.", file=sys.stderr)
    raise SystemExit(2)

required = {"cpu", "memory", "pids"}
available = set((parent / "cgroup.controllers").read_text().split())
enabled = set((parent / "cgroup.subtree_control").read_text().split())
if not required <= available or not required <= enabled:
    print("The delegated subtree must already expose and enable cpu, memory, and pids.", file=sys.stderr)
    raise SystemExit(2)

cpu_quota, cpu_period = (int(part) for part in (parent / "cpu.max").read_text().split())
memory_max = int((parent / "memory.max").read_text().strip())
pids_max = int((parent / "pids.max").read_text().strip())
if not (1000 <= cpu_quota <= cpu_period <= 1_000_000):
    print("The delegated subtree must have a finite CPU cap of at most one logical CPU.", file=sys.stderr)
    raise SystemExit(2)
if not (256 * 1024 * 1024 <= memory_max <= 1024 * 1024 * 1024):
    print("The delegated subtree must have a finite memory.max between 256 MiB and 1 GiB.", file=sys.stderr)
    raise SystemExit(2)
if not (4 <= pids_max <= 64):
    print("The delegated subtree must have a finite pids.max between 4 and 64.", file=sys.stderr)
    raise SystemExit(2)

hard_ancestor = None
hard_limits = None
for ancestor in parent.parents:
    if ancestor == root:
        break
    if os.access(ancestor, os.W_OK | os.X_OK):
        continue
    try:
        quota, period = (int(part) for part in (ancestor / "cpu.max").read_text().split())
        memory = int((ancestor / "memory.max").read_text().strip())
        pids = int((ancestor / "pids.max").read_text().strip())
    except (OSError, ValueError):
        continue
    if 1000 <= quota <= period <= 1_000_000 and 256 * 1024 * 1024 <= memory <= 2 * 1024 * 1024 * 1024 and 4 <= pids <= 128:
        hard_ancestor = ancestor
        hard_limits = {"cpu_max": f"{quota} {period}", "memory_max_bytes": memory, "pids_max": pids}
        break
if hard_ancestor is None:
    print("No non-writable ancestor with finite CPU, memory, and process ceilings was found.", file=sys.stderr)
    raise SystemExit(2)

populated = (parent / "cgroup.events").read_text().split()
procs = (parent / "cgroup.procs").read_text().split()
child_groups = [entry for entry in parent.iterdir() if entry.is_dir()]
if "populated" not in populated or populated[populated.index("populated") + 1] != "0" or procs or child_groups:
    print("The delegated subtree must be empty and exclusive to this one CI execution.", file=sys.stderr)
    raise SystemExit(2)

boundary = {
    "schema_version": 1,
    "control_id": "GRC-EXEC-01",
    "preflight_status": "pass",
    "delegated_parent_relative": str(parent.relative_to(root)),
    "delegated_parent_limits": {
        "cpu_max": f"{cpu_quota} {cpu_period}",
        "memory_max_bytes": memory_max,
        "pids_max": pids_max,
    },
    "non_writable_hard_ancestor_relative": str(hard_ancestor.relative_to(root)),
    "non_writable_ancestor_limits": hard_limits,
    "note": "Preflight metadata only; it does not attest to successful per-workload limit tests.",
}
boundary_path = Path(sys.argv[2])
boundary_path.write_text(json.dumps(boundary, indent=2, sort_keys=True) + "\n", encoding="utf-8")
boundary_path.chmod(0o600)
PY
if [[ "${exit_code:-0}" -ne 0 ]]; then
  fail "Delegated cgroup v2 preflight failed; see the validation message above."
fi

uid="$(id -u)"
gid="$(id -g)"
run_tag="${GITHUB_RUN_ID:-local}-${GITHUB_RUN_ATTEMPT:-1}"
image="siem-guardrail-ci:${run_tag//[^a-zA-Z0-9_.-]/-}"
workspace="$(realpath "$GITHUB_WORKSPACE")"
parent="$(realpath "$GUARDRAIL_CGROUP_PARENT")"

cleanup() {
  docker image rm "$image" >/dev/null 2>&1 || true
}
trap cleanup EXIT

cd "$workspace"
docker build --file .github/docker/guardrails.Dockerfile --tag "$image" . || fail "Docker image build failed; tests were not run."

set +e
docker run --rm --init \
  --name "siem-guardrail-${run_tag//[^a-zA-Z0-9_.-]/-}" \
  --network none \
  --read-only \
  --user "$uid:$gid" \
  --cap-drop ALL \
  --security-opt no-new-privileges:true \
  --cgroupns host \
  --cpus 1 \
  --memory 1g \
  --pids-limit 64 \
  --tmpfs /tmp:rw,noexec,nosuid,nodev,size=16m \
  --mount "type=bind,src=$parent,dst=/delegated-cgroup" \
  --mount "type=bind,src=$GUARDRAIL_EVIDENCE_DIR,dst=/output" \
  --env SIEM_GUARDRAIL_CGROUP_FS_ROOT=/delegated-cgroup \
  --env PYTHONDONTWRITEBYTECODE=1 \
  "$image" \
  python3 scripts/resource_guardrails.py \
    --cgroup-parent /delegated-cgroup \
    --profile config/resource-guardrail-profile.example.json \
    --output /output/resource-guardrail-evidence.json
run_rc=$?
set -e

if [[ ! -s "$REPORT_PATH" ]]; then
  cat >"$REPORT_PATH" <<'JSON'
{
  "schema_version": 1,
  "control_id": "GRC-EXEC-01",
  "overall_status": "not_run",
  "note": "Container failed before it wrote a test report; no resource-limit test result is available."
}
JSON
  chmod 600 "$REPORT_PATH"
fi

post_rc=0
python3 - "$GUARDRAIL_CGROUP_PARENT" "$REPORT_PATH" <<'PY' || post_rc=$?
import json
import sys
from pathlib import Path

parent = Path(sys.argv[1])
report_path = Path(sys.argv[2])
events = (parent / "cgroup.events").read_text().split()
procs = (parent / "cgroup.procs").read_text().split()
children = [entry for entry in parent.iterdir() if entry.is_dir()]
clean = "populated" in events and events[events.index("populated") + 1] == "0" and not procs and not children
if not clean:
    report = json.loads(report_path.read_text(encoding="utf-8"))
    report["overall_status"] = "fail"
    report["cleanup_verification"] = "fail"
    report["cleanup_note"] = "The delegated parent is not empty after the container stopped; inspect it before reuse."
    report_path.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print("Delegated cgroup parent was not empty after the run.", file=sys.stderr)
else:
    report = json.loads(report_path.read_text(encoding="utf-8"))
    report["cleanup_verification"] = "pass"
    report_path.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
PY
if [[ "$post_rc" -ne 0 ]]; then
  run_rc=1
fi
exit "$run_rc"
