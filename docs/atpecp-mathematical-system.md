# ATPECP bounded mathematical system

## Claim boundary

This document defines a finite, executable defensive model. It does **not** solve P vs NP, decide the general Halting Problem, prove arbitrary kernel correctness, or establish that telemetry is truthful. Those claims would exceed what the model can logically establish.

The model is useful because it turns the operational questions into explicit invariants:

- Are scores bounded?
- Does graph propagation remain bounded and contractive under stated parameters?
- Does the selected response fit its budget?
- Can audit tampering be detected?
- Do all reachable states of the finite approval controller satisfy its safety properties?

The executable companion is `labs/atpecp_defensive_kernel_lab/validation/formal_invariants.py`.

## 1. Event risk as a bounded ranking function

For an event `e`, define:

```text
R(e) = clamp(0.30 B(c) + 0.25 S(s) + 0.15 N(e)
             + 0.20 C(a) + 0.10 Q(e), 0, 1)
```

where:

- `B(c)` is the category baseline;
- `S(s)` is the severity value;
- `N(e)` is novelty;
- `C(a)` is asset criticality;
- `Q(e)` is detector confidence;
- `clamp(x,0,1)=min(1,max(0,x))`.

**Invariant R1:** `0 <= R(e) <= 1` for every accepted event. This is a range guarantee, not a probability calibration or proof of compromise.

## 2. Risk propagation on a finite graph

Let `G=(V,E)` be a directed asset graph. Each node has initial risk `r_v^0 ∈ [0,1]`. For an edge `(u,v)` with weight `w_uv ∈ [0,1]`, the bounded update is:

```text
r_v^(k+1) = max(r_v^k, max_u [ d · w_uv · r_u^k ])
```

with decay `d ∈ [0,1]` and a finite iteration cap `K`.

Under the max norm, the propagation contribution has Lipschitz factor:

```text
q = d · max(w_uv)
```

If `q < 1`, repeated propagation is contractive for the propagated contribution. The implementation still uses a finite `K`; it does not claim an infinite-run theorem about a changing real network.

**Invariant G1:** all returned node risks remain in `[0,1]`.

**Invariant G2:** the computation terminates after at most `K` iterations, with `K <= 32` in the implementation.

## 3. Response selection under a budget

Each control `i` has cost `c_i`, effectiveness `e_i`, disruption `d_i`, and protected nodes `P_i`. The objective is:

```text
J(S) = α · mean(residual_risk(S))
     + β · normalized_cost(S)
     + γ · disruption(S)
```

subject to:

```text
Σ_{i∈S} c_i <= Budget
```

The implementation uses a deterministic greedy choice. The general combinatorial selection problem contains knapsack-like instances and is not claimed to be globally optimal. The mathematical guarantee is only feasibility and deterministic tie-breaking.

**Invariant C1:** selected controls have unique IDs.

**Invariant C2:** `budget_used <= Budget`.

## 4. Process supervision as a bounded safety property

For a process launched by the tool, define a deadline `D = start + timeout`. The supervisor permits an observed completion before `D`, or sends termination to the process group after the deadline.

This proves only a bounded property about processes that this supervisor starts:

```text
observed_result ∈ {completed, timeout_killed}
```

It does not decide whether an arbitrary program terminates, which would require solving the general Halting Problem.

## 5. Audit integrity

For records `x_1,...,x_n`, let `h_0 = GENESIS` and:

```text
h_i = HMAC_K(h_(i-1) || canonical_json(x_i))
```

Verification recomputes the chain and uses constant-time digest comparison.

**Invariant A1:** modification of a record or predecessor link is detected when the verifier controls the key and the original chain is available.

This provides integrity evidence for the exported sequence. It does not prove that the original sensor observed the truth.

## 6. Finite-state approval safety

The repository's finite-state checker explores a deliberately small transition system with identity, policy, independent approval, dispatch, enforcement verification, and audit recording. It checks:

```text
dispatch ⇒ identity_valid ∧ policy_allowed ∧ required_approval
approval ⇒ authorized_independent_approver
enforcement_verified ⇒ dispatched
block_claim ⇒ enforcement_verified ∧ audit_recorded
```

Exhaustive exploration of this finite model is a real proof of those invariants **within the model**. It is not a proof that the Python code, kernel, SIEM, identity provider, or production deployment refines the model. Refinement requires separate code review and integration evidence.

## 7. Contamination and provenance

Schema validation rejects duplicates, unknown fields, out-of-order timestamps, and oversized lines. A schema-valid semantic mutation is intentionally accepted as a blind spot in the adversarial fixture. This is the correct result: syntax cannot establish truth.

To reduce that blind spot in a real deployment, combine:

- signed or HMAC-authenticated exports with protected key custody;
- independent sources and cross-source consistency checks;
- monotonic sequence numbers and replay windows;
- sensor health and loss counters;
- least-privilege collection;
- human review for high-impact response.

None of these makes an untrusted sensor omniscient; they reduce uncertainty and make manipulation more detectable.

## 8. Executable check

From the laboratory directory:

```bash
python3 validation/formal_invariants.py
```

The checker reports each invariant, the contraction factor, budget feasibility, audit tamper detection, and the number of reachable finite-controller states. It also prints an explicit `not_proven` list so a passing run cannot be misrepresented as a solution to P vs NP or the Halting Problem.
