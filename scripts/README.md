# Safe lab scripts

Scripts in this directory are local-only tools for parsing synthetic events, scoring priorities, checking graph reachability, and stress-testing a small dynamical model. They do not scan networks, access credentials, or control production systems.

Read each script’s header and assumptions before running it. Do not add destructive operations or execute scripts against systems outside your authorization.

## Kali Linux Shell practice

The local Bash exercises for synthetic log triage, evidence handling, and optional Wazuh validation are documented in [the Kali Shell practice guide](kali/README.md). The full walkthrough and official references are in [the Kali Linux Shell practices document](../docs/kali-shell-practices.md).

## Report-only event pipeline

`lab_pipeline.py` consumes one sorted, finite JSONL window using an allowlisted schema. It is bounded to 10,000 records and 4,096 bytes per line, rejects duplicate IDs and unknown fields, and emits only review candidates with an input hash. It is not a Wazuh/Splunk connector and never executes response actions. See [the reference pipeline design](../docs/reference-lab-pipeline.md).

```bash
python3 scripts/lab_pipeline.py sample-logs/lab-pipeline-events.jsonl
```

## Resource guardrail harness

`resource_guardrails.py` runs bounded synthetic tests for cgroup v2 CPU quota, `memory.max`, and `pids.max`. It uses a fixed local worker fixture and a versioned example profile. It requires an existing, user-owned cgroup v2 parent with `cpu`, `memory`, and `pids` already exposed and enabled for child groups. It creates only uniquely named child cgroups beneath that parent, moves only its own worker into them, and removes each group after cleanup.

The harness refuses to run as root. Its fixed worker independently checks that it has finite, bounded cgroup limits before allocating memory or creating child processes, so invoking the fixture directly outside the harness cannot start an unbounded test. The code never enables controllers, changes a parent limit, scans or signals unrelated processes, runs arbitrary commands, uses network access, or falls back to `ulimit` or per-user process limits. The safety timeout only prevents a stuck fixture; this harness does not validate the GRC wall-clock enforcement control. A report with `overall_status: not_run` means no limit test was executed and is not evidence of enforcement.

After an administrator or platform owner has provided a delegated test parent, run from the repository root:

```bash
python3 scripts/resource_guardrails.py \
  --cgroup-parent /sys/fs/cgroup/path/to/delegated-test-parent \
  --profile config/resource-guardrail-profile.example.json \
  --output /tmp/resource-guardrail-evidence.json
```

Do not run with `sudo` or point the harness at the cgroup mount root. The example profile caps memory at 128 MiB, CPU at 25% of one logical CPU, and the workload at four processes. It runs each below-limit and over-limit case three times. Review the generated JSON report; any failed or not-run case means GRC-EXEC-01 has not passed this test suite. The JSON is local evidence and should not be committed if it contains environment details.

Run resource-free unit tests with:

```bash
python3 -m unittest discover -s tests -v
```

## Manual CI/CD execution in Docker

The manual GitHub Actions workflow is `.github/workflows/resource-guardrails.yml`; its wrapper and minimal image recipe are `.github/scripts/run-resource-guardrails-docker.sh` and `.github/docker/guardrails.Dockerfile`. It runs only on protected `main`, on a dedicated self-hosted Linux runner labeled `cgroup-v2-delegated`, and through the `runtime-guardrails` GitHub Environment. Configure that Environment with required reviewers and define its `GUARDRAIL_CGROUP_PARENT` variable as the host path to one dedicated, empty cgroup v2 subtree.

Before enabling the runner, its administrator must delegate that subtree to the non-root runner UID and pre-enable `cpu`, `memory`, and `pids` for child groups. The subtree itself must have finite ceilings of at most one CPU, 1 GiB of memory, and 64 processes. It must be exclusive to this workflow and protected by a non-writable ancestor with finite ceilings no higher than two CPUs, 2 GiB of memory, and 128 processes. That outer cap must be enforced by the host, not by the workflow. The wrapper checks that the subtree is empty, owned by the runner UID, writable, and correctly bounded; it never creates or reconfigures the parent. Prepare a fresh empty delegated subtree after each run if the runner's cgroup manager does not preserve this state.

The wrapper builds a small local image and does not use Docker `--privileged`. It drops all Linux capabilities, sets `no-new-privileges`, disables networking, mounts the repository read-only, and exposes only the explicitly delegated cgroup subtree and a private evidence directory as writable mounts. It uses the host cgroup namespace so the process can be moved into its delegated test cgroup; therefore use only a dedicated, protected runner and keep the rest of the host cgroup filesystem inaccessible for writes. Container-level CPU, memory, and PID ceilings provide additional limits for the supervisor; the delegated parent and its non-writable ancestor bound the test workers.

The workflow is intentionally manual and serialized. Do not add `pull_request` or untrusted-branch triggers to a self-hosted runner with Docker access. Protect `main`, restrict workflow/environment administration, review changes to the harness, and pin the base image and third-party Actions to approved immutable digests/commit SHAs before production use. A JSON artifact with `not_run`, missing cases, or any failed case is not a passing GRC result. The workflow validates CPU quota, memory ceiling, and process-count enforcement only; it does not validate the wall-clock policy or prove host-wide isolation.
