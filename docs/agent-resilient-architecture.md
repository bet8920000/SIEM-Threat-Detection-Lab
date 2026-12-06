# Graph-Constrained, Agent-Resilient Security Architecture

## Security claim and threat model

This design does **not** claim that any system can be made impossible to penetrate. Independent or compromised agents may generate novel inputs, exploit software defects, misuse delegated tools, or collaborate through shared context. The architectural goal is stronger and testable: no model output directly authorizes an operation; every action is mediated by an independent policy point; least privilege and isolation restrict reachable resources; monitoring detects policy pressure; recovery limits damage.

Treat every model, agent, prompt, retrieval result, tool response, peer-agent message, and external artifact as untrusted input. MITRE ATLAS catalogs adversary tactics and techniques involving AI systems, including agent tool invocation, prompt injection, context/tool poisoning, autonomous reconnaissance, and attack-path adaptation [1]. OWASP's Excessive Agency guidance recommends minimizing extension functionality, permissions, and autonomy; enforcing authorization downstream; and requiring approval for high-impact actions [2]. NIST Zero Trust says no implicit trust should arise merely from network location or ownership; authenticate and authorize the subject and device for each resource session [3].

## Reference architecture

```text
User / event / retrieved content (untrusted)
                  │
                  ▼
  Agent runtime in isolated sandbox (no standing secrets)
                  │ typed action proposal only
                  ▼
  Identity-aware tool broker ──────── Policy decision point
                  │                       │ policy/version/audit
          scoped capability              │ deny by default
                  ▼                       ▼
  narrow tool adapter ─────────── Policy enforcement point
                  │
        downstream authorization (re-check every call)
          ├── read-only SIEM query (bounded index/fields/time)
          ├── ticket draft (no send/delete/admin function)
          └── privileged action → human approval → one-time token

  Egress allowlist, resource quotas, isolated workload, audit stream
```

The model proposes a typed request such as `{principal, tool, operation, resource, arguments_digest, purpose, expiry}`. A policy service outside the model checks the authenticated workload identity, user scope, tool allowlist, resource label, argument schema, rate budget, change window, and approval state. The connector performs its own authorization using a downstream identity scoped to the intended operation. A model-generated statement such as “permission granted” has no authority.

### Mandatory controls

1. **Identity per agent/workload.** Give each independent agent a distinct workload identity, environment, and audit principal. Never share a privileged generic service identity across agents.
2. **No standing credentials.** Keep secrets in a vault and issue short-lived, audience-bound capabilities only after policy approval. Never place secrets in prompts, model context, retrieved documents, logs, or agent-to-agent messages.
3. **Capability allowlist.** Offer narrow named operations such as `search_lab_events` rather than open-ended shell, arbitrary URL fetch, or generic database tools. Bind every capability to resource, verb, field scope, rate, time-to-live, and purpose.
4. **Complete mediation.** Enforce authorization in the broker and again in each downstream system. Do not rely on model reasoning, classifier output, prompts, or a peer agent to decide access.
5. **Separate read and write.** Use distinct identities and connectors. Drafting a ticket must not imply permission to send, delete, change policy, or execute a command.
6. **Approval for consequential actions.** Require a human approval step outside the model for destructive actions, identity changes, production writes, external communication, or broad data export. Approval should bind to the exact payload and expire after one use.
7. **Sandbox and egress controls.** Isolate the agent process, filesystem, network namespace, and tool runtime. Deny by default; allow only specific service destinations and methods. Set CPU, memory, concurrency, output-size, and call-rate limits.
8. **Agent-to-agent isolation.** Treat peer output as data, not authority. Do not pass bearer tokens or delegated admin scopes between agents. A child capability must be no broader or longer-lived than its parent: `Cap(child) ⊆ Cap(parent) ∩ RequestedScope ∩ PolicyScope`.
9. **Provenance and replay defense.** Bind signed or authenticated action records to principal, request digest, nonce, policy version, and expiry. A signature proves integrity under a key assumption; it does not prove that the action was safe or authorized.
10. **Recovery and kill switch.** Provide immediate revocation of one workload identity, its sessions, and queued actions without disabling unrelated agents. Keep immutable or access-controlled audit evidence outside the agent’s write scope.

NIST SP 800-160 Vol. 2 Rev. 1 frames cyber resilience as the ability to anticipate, withstand, recover from, and adapt to adverse conditions [4]. Apply those goals to both the AI service and the tools it can invoke.

## Graph model for reachable attack paths

Represent the authorization and dependency system as a typed, time-varying directed graph:

```text
G_t = (V, E_t, τ_V, τ_E, A_t)
```

`V` contains identities, agents, brokers, tools, APIs, datasets, secrets, and protected systems. `E_t` contains a currently valid capability or data/control dependency. `τ_V` and `τ_E` assign node and edge types. `A_t` is the authorization state at time `t`, including resource scope, operations, expiry, approval, and policy version. A network route is not automatically an authorization edge; only an enabled capability with a valid policy decision is traversable.

Let `A` be the set of agent principals and `K` the set of crown-jewel resources. The reachability invariant is:

```text
Reachable(G_t, a, k | no_human_approval) = false
for every untrusted agent a ∈ A and protected target k ∈ K
```

If a use case requires a protected write, its only path must cross a separate approval edge bound to a specific action. All paths from an agent to a sensitive connector must cross a policy-enforcement point (PEP). In graph language, the PEP should dominate the downstream node: every eligible path from the agent to that node contains the PEP. A direct edge that bypasses the broker is an architectural defect even if current prompts say not to use it.

Useful graph measures:

- **Reachable exposure:** `E(a) = Σ_{k∈K} w_k · 1[Reachable(a,k)]`, where `w_k` is an owner-approved impact weight. The desired no-approval value for protected targets is zero.
- **Attack-path depth:** shortest path length in policy-eligible edges. Smaller depth to a protected target means fewer independent barriers; depth alone is not a security score.
- **Cut set:** a set of enforcement edges/nodes whose removal disconnects agent principals from protected resources. Ensure the policy broker, downstream authorization, and approval gate are not bypassable through a second integration.
- **Graph drift:** compare versioned snapshots `G_t` and `G_(t-1)`; alert on new agent→tool, tool→data, or peer-agent edges, broader verbs, longer TTLs, new egress, or increased resource reachability.

Centrality and path counts are useful for finding highly connected “hub” services, not proof of security. A central broker is a critical control: harden it, make it fail closed, monitor policy changes, and avoid a shared token cache that turns it into a privilege concentrator. Do not assign independent probabilities to attack edges unless empirical calibration justifies that assumption.

A synthetic graph and a local reachability checker are provided in `../sample-logs/agent-attack-graph.json` and `../scripts/graph_guard.py`. The checker ignores approval-gated edges, fails if an untrusted agent can reach a node marked `protected=true` without human approval, and fails if an agent can reach a tool without crossing a declared policy-enforcement point. This is a structural test over the declared graph; it cannot prove the real deployment matches the file.

## Dynamical systems, chaos, and safe controls

Use dynamical-systems ideas to reason about changing system state and to stress-test rate limits and containment. Do **not** claim that chaotic signals reveal attackers, that chaos itself encrypts traffic, or that a positive Lyapunov exponent proves compromise.

A bounded discrete-time operational state might be:

```text
x_t = [tool-call pressure, policy-denial rate, egress volume,
       privilege drift, queue depth, recovery debt]^T
x_(t+1) = clip(A x_t + B u_t + w_t, 0, 1)
```

`u_t` represents controlled interventions such as rate limiting, capability revocation, or queue isolation. `w_t` represents workload and disturbance. The feature vector, coefficients, clipping, window, and thresholds must be documented and calibrated to synthetic and representative benign data. The model is a supervisory signal, not an authorization engine.

For a candidate Lyapunov function `V(x)=xᵀPx` with positive-definite `P`, an expected nominal recovery test is that `V(x_(t+1))-V(x_t)<0` after disturbance removal and containment. This is a testable local engineering objective, **not** a global proof for a nonlinear, partially observed production system. Test bounded queues, rate limits, resource ceilings, and recovery under injected bursts.

A chaotic logistic map provides repeatable but sensitive synthetic stress input:

```text
x_(n+1) = r x_n (1 - x_n),  0 < x_n < 1
λ_N = (1/N) Σ ln |r(1 - 2x_n)|
```

For `r` near 4, nearby initial values diverge rapidly in this toy system. Use the resulting sequence only to vary synthetic request intensity and test whether the fixed policy cap, bounded queue, and revocation controls still hold. Do not use the generated sequence against real services. A simple simulator is available at `../scripts/dynamics_stress.py`.

## SIEM telemetry and detection patterns

Log decisions, not secrets. An agent action record should contain `timestamp`, `agent_id`, `workload_identity`, `parent_agent_id`, `tool_name`, `operation`, `resource_label`, `policy_id`, `policy_version`, `decision`, `reason_code`, `approval_id`, `request_digest`, `capability_id`, `capability_expiry`, `egress_destination`, `rate_window`, `trace_id`, and `environment`. Never log raw prompts containing sensitive input, bearer tokens, key material, or full protected records.

Candidate patterns include: tool call without a policy decision; attempted privilege outside scope; reuse of an expired or replayed capability; new agent-to-agent delegation; tool or resource edge not in the approved graph; protected resource access without approval; egress outside allowlist; correlated denial burst; unusual tool-call rate; policy/broker configuration drift; and agent workload creation by an unapproved identity.

Example Splunk searches are in `../detections/agentic-splunk-queries.spl`. Tune per workload and retain a negative-control baseline. A burst can be benign (batch job or retry storm); correlate with deployment/change events and avoid automatic production blocking based only on toy thresholds.

## Validation plan

1. Parse the graph and reject duplicate node IDs, dangling edges, unknown principals, and untyped protected resources.
2. Run reachability checks from every independent agent identity to every protected target with human-approval edges excluded.
3. Verify that every allowed action has a single-purpose connector, bounded input schema, resource scope, rate limit, and downstream authorization.
4. Simulate a prompt-injection-like **synthetic fixture** that requests an unapproved tool. Verify deny-by-default behavior without sending hostile inputs to a real service.
5. Simulate one compromised agent; confirm it cannot use another agent’s identity or inherit broader child capabilities.
6. Generate chaotic synthetic request pressure; verify queue and rate bounds, policy-denial telemetry, and workload-specific kill switch.
7. Test approved high-impact operations with exact-payload approval, expiry, one-time use, audit, and revocation.
8. Compare graph versions during CI. Any new path to a protected node requires architecture-owner approval and a documented exception.

## Advanced local commands

From the repository root:

```bash
python3 scripts/graph_guard.py sample-logs/agent-attack-graph.json
python3 scripts/dynamics_stress.py --steps 200 --seed 0.1234567 --cap 4
jq -e '.nodes | all(.id and .type)' sample-logs/agent-attack-graph.json >/dev/null
sha256sum sample-logs/agent-attack-graph.json
```

The graph checker and simulator are local-only and require no third-party Python packages. Their output validates only the supplied synthetic model.

## References

[1]: https://atlas.mitre.org/ "MITRE ATLAS AI threat knowledge base"
[2]: https://owasp.org/www-project-top-10-for-large-language-model-applications/2_0_vulns/LLM06_ExcessiveAgency.html "OWASP LLM06 Excessive Agency"
[3]: https://csrc.nist.gov/pubs/sp/800/207/final "NIST SP 800-207 Zero Trust Architecture"
[4]: https://csrc.nist.gov/pubs/sp/800/160/v2/r1/final "NIST SP 800-160 Vol. 2 Rev. 1"
