# ATPECP Defensive Kernel Lab

This is an executable **user-space defensive reference monitor** and synthetic attack-simulation lab.
It is not a Linux kernel, kernel module, eBPF program, or production endpoint agent. It does not attack,
scan, exploit, or modify a real system. The demo generates synthetic telemetry only.

## Requirements
- Python 3.10+
- Linux, Kali, macOS, or Windows
- No third-party packages

## Run
```bash
python3 -m unittest discover -s tests -v
python3 shield.py demo
python3 shield.py extreme-demo
python3 benchmark.py
python3 shield.py guard --timeout 1 -- python3 -c "while True: pass"
```

## What is actually implemented
- Bounded weighted risk score (heuristic; not a calibrated probability).
- Dynamic graph risk propagation with bounded iterations.
- Greedy control selection under a response budget, minimizing a weighted objective:
  `J = alpha * residual_risk + beta * normalized_cost + gamma * service_disruption`.
- Correlation rules for synthetic mass file changes, authentication bursts, unusual egress and unsigned processes.
- HMAC-SHA256 chained audit records to detect tampering in an exported sequence.
- Bounded execution of an explicitly supplied lab process. A timeout kills its process group on POSIX.
- A deterministic five-host stress scenario with 200+ synthetic events, a cyclic graph, bounded propagation,
  budgeted controls and an HMAC audit chain.

## Extreme scenario: what it proves

`extreme-demo` increases volume and topology complexity without increasing real-world capability. It creates
synthetic telemetry for five lab hosts, correlates event bursts, propagates risk for a bounded number of
iterations, chooses controls under a budget, and verifies the exported audit chain. It does not open sockets,
alter files, change privileges, load eBPF/LSM, scan, exploit, or isolate a real endpoint. Its output includes
event count, host count, alert count, bounded risk values, and an explicit safety boundary.

## Medición y CI

`benchmark.py` ejecuta cinco iteraciones deterministas del escenario extremo y publica tiempos mínimo,
medio y máximo, junto con el número de eventos, hosts y la validez de la auditoría. No impone un umbral
de hardware frágil: sirve para comparar regresiones en el mismo entorno. El workflow
`.github/workflows/atpecp.yml` ejecuta compilación, las pruebas unitarias, validación de límites y el
benchmark en cada cambio de esta carpeta.

## Mathematics: honest limits
- P vs NP is not solved. The response planner is a greedy approximation to a combinatorial optimization problem.
- The Halting Problem is not solved. The process guard enforces a wall-clock bound on a process that this tool launches.
- Risk scores are heuristic ranking values, not probabilities or proofs.

## Safety
Do not run this with root privileges. Do not point it at production directories or untrusted commands.
The demo is synthetic. Real kernel telemetry requires a separately reviewed eBPF/LSM implementation,
least privilege, signed policies, audit protections, and rollback planning.
