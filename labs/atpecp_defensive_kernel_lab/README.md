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
./validate_from_zero.sh
python3 validation/formal_invariants.py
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

## Protocolo de validación reproducible

`validate_from_zero.sh` está diseñado para ejecutarse con un usuario normal en Kali Linux. Elimina cachés
locales, comprueba la versión de Python, compila los módulos, ejecuta la suite, evalúa casos sintéticos
etiquetados, mide carga y crea evidencia en `evidence/`. No requiere paquetes de terceros ni privilegios.

La matriz de detección contiene 10 casos: positivos aislados, un positivo compuesto y controles negativos
por debajo de cada umbral. En la ejecución de referencia se obtuvieron 10/10 casos exactamente coincidentes,
con TP=2, FP=0, FN=0 y TN=8 para cada señal. Esto describe únicamente el fixture y sus umbrales; no es una
tasa de producción.

La prueba de carga repite el escenario extremo 1.000 veces: 230.000 eventos sintéticos, percentiles p50/p95/p99,
throughput y verificación de que la propagación y la auditoría siguen acotadas. Los tiempos dependen del equipo,
de la versión de Python y del planificador; no son un SLA.

### Instancia adversarial segura

`validation/contamination_validation.py` modela contaminación de telemetría sin inyectar nada en el kernel:
replay/duplicados, campos no autorizados, timestamps reordenados, registros sobredimensionados y un cambio
semántico que sigue siendo válido para el esquema. Los cuatro primeros casos deben rechazarse. El último se
conserva deliberadamente como punto ciego: un sensor no confiable puede producir datos sintácticamente válidos
pero falsos, y el parser no puede resolver esa verdad por sí solo. La defensa requiere procedencia firmada,
fuentes independientes, invariantes temporales, control de acceso al sensor y revisión humana.

Esto no resuelve P vs NP ni el problema de la parada. Una inyección de kernel tampoco los resolvería; solo
comprometería el entorno y haría inválida la evidencia. El laboratorio permanece en espacio de usuario, con
telemetría sintética y acciones acotadas.

La especificación completa está en [`docs/atpecp-mathematical-system.md`](../../../docs/atpecp-mathematical-system.md).
Define el rango del riesgo, la contracción de la propagación, la factibilidad presupuestaria, la integridad
HMAC, la supervisión temporal y el modelo finito de aprobación. El verificador imprime explícitamente qué
queda fuera de lo demostrado.

## Integración SIEM

`integrations/` contiene el handoff normalizado para Splunk HEC y reglas de prueba para Wazuh. El emisor de
Splunk funciona en `DRY_RUN` por defecto y solo transmite con `--send`, un endpoint explícito y el token en una
variable de entorno. La configuración Wazuh debe validarse con `wazuh-logtest` en la versión desplegada.

La validación local demuestra el flujo fuente sintética → detector → métrica normalizada → payload SIEM. No se
afirma una alerta real de Wazuh o Splunk hasta ejecutar el gate contra una instancia autorizada, registrar su
versión, conservar la respuesta y obtener revisión independiente. Consulta
[`integrations/README.md`](integrations/README.md) para ese procedimiento.

## Evidencia publicada

- [`validation_report.md`](evidence/validation_report.md): informe legible con matriz y carga.
- [`validation_report.json`](evidence/validation_report.json): resultados estructurados y limitaciones.
- [`terminal-validation.txt`](evidence/terminal-validation.txt): transcripción de la ejecución desde cero.
- [`splunk-hec-dry-run.json`](evidence/splunk-hec-dry-run.json): payload normalizado sin transmisión de red.

## Mathematics: honest limits
- P vs NP is not solved. The response planner is a greedy approximation to a combinatorial optimization problem.
- The Halting Problem is not solved. The process guard enforces a wall-clock bound on a process that this tool launches.
- Risk scores are heuristic ranking values, not probabilities or proofs.

## Safety
Do not run this with root privileges. Do not point it at production directories or untrusted commands.
The demo is synthetic. Real kernel telemetry requires a separately reviewed eBPF/LSM implementation,
least privilege, signed policies, audit protections, and rollback planning.
