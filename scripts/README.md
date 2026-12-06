# Safe lab scripts

Scripts in this directory are local-only demonstrations for parsing synthetic events, calculating transparent prioritization scores, checking graph reachability, and stress-testing a toy dynamical model. They have no network scanning, credential access, or production-control behavior.

Read each script’s header and assumptions before running it. Do not add destructive operations or execute scripts against systems outside your authorization.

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
