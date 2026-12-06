# Contributing

Contributions should remain defensive, reproducible, and limited to systems and data that the contributor owns or is explicitly authorized to assess.

## Before opening a pull request

Run the complete test suite from the repository root:

```bash
python3 -m unittest discover -s tests -v
python3 -m unittest discover -s labs/atpecp_defensive_kernel_lab/tests -v
python3 labs/atpecp_defensive_kernel_lab/benchmark.py
```

For changes to the ATPECP lab, also run:

```bash
python3 labs/atpecp_defensive_kernel_lab/shield.py demo
python3 labs/atpecp_defensive_kernel_lab/shield.py extreme-demo
```

Do not commit credentials, private keys, production telemetry, generated environment evidence, or `__pycache__` directories. Keep synthetic fixtures small, deterministic, and documented.

## Safety review

Pull requests must preserve the report-only or explicitly bounded behavior of the project. Do not add unauthorized scanning, exploitation, credential collection, privilege escalation, persistence, destructive actions, automatic production containment, or unrestricted command execution. Changes involving cgroups, Docker, self-hosted runners, eBPF, LSM, or policy enforcement need an explicit threat model, least-privilege analysis, failure behavior, and rollback notes.

Explain mathematical assumptions honestly. Heuristics must not be presented as proofs, probabilities, or solutions to P vs NP or the Halting Problem.
