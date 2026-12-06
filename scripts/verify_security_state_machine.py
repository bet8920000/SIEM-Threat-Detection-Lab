#!/usr/bin/env python3
"""Exhaustively check a small finite response-controller model.

This verifies only the abstract transition system defined here. It does not
prove that a deployed application or operating system enforces the same model.
"""
from __future__ import annotations

import argparse
import json
from collections import deque
from dataclasses import asdict, dataclass, replace


@dataclass(frozen=True)
class State:
    approval_required: bool
    identity_valid: bool = False
    policy_allowed: bool = False
    approver_authorized: bool = False
    approval_granted: bool = False
    action_dispatched: bool = False
    enforcement_verified: bool = False
    audit_recorded: bool = False
    block_claimed: bool = False


def successors(state: State, unsafe_dispatch: bool = False):
    """Yield labeled transitions permitted by the abstract controller."""
    if not state.identity_valid:
        yield "validate_request_identity", replace(state, identity_valid=True)
    if state.identity_valid and not state.policy_allowed:
        yield "policy_allow", replace(state, policy_allowed=True)
    if not state.approver_authorized:
        yield "validate_independent_approver", replace(state, approver_authorized=True)
    if state.approval_required and state.approver_authorized and not state.approval_granted:
        yield "grant_approval", replace(state, approval_granted=True)

    dispatch_ready = (
        state.identity_valid
        and state.policy_allowed
        and (not state.approval_required or state.approval_granted)
    )
    if not state.action_dispatched and (dispatch_ready or unsafe_dispatch):
        yield "dispatch_action", replace(state, action_dispatched=True)
    if state.action_dispatched and not state.enforcement_verified:
        yield "verify_enforcement_outcome", replace(state, enforcement_verified=True)
    if not state.audit_recorded:
        yield "record_audit", replace(state, audit_recorded=True)
    if (
        state.enforcement_verified
        and state.audit_recorded
        and not state.block_claimed
    ):
        yield "claim_blocked_after_verification", replace(state, block_claimed=True)


def violations(state: State) -> list[str]:
    failures = []
    if state.action_dispatched and not (
        state.identity_valid
        and state.policy_allowed
        and (not state.approval_required or state.approval_granted)
    ):
        failures.append("dispatch_requires_valid_identity_policy_and_required_approval")
    if state.approval_granted and not state.approver_authorized:
        failures.append("approval_requires_independent_approver_authorization")
    if state.enforcement_verified and not state.action_dispatched:
        failures.append("enforcement_verification_requires_dispatched_action")
    if state.block_claimed and not (state.enforcement_verified and state.audit_recorded):
        failures.append("block_claim_requires_verified_enforcement_and_audit")
    return failures


def check_model(unsafe_dispatch: bool = False) -> dict:
    """Explore every reachable state from low- and high-impact initial modes."""
    initial_states = (State(approval_required=False), State(approval_required=True))
    queue = deque(initial_states)
    parent: dict[State, tuple[State, str] | None] = {state: None for state in initial_states}
    transition_attempts = 0

    while queue:
        current = queue.popleft()
        failed = violations(current)
        if failed:
            trace = []
            cursor = current
            while parent[cursor] is not None:
                previous, action = parent[cursor]  # type: ignore[misc]
                trace.append({"action": action, "state": asdict(cursor)})
                cursor = previous
            trace.reverse()
            return {
                "result": "counterexample_found",
                "checked_states": len(parent),
                "transition_attempts": transition_attempts,
                "violations": failed,
                "counterexample_trace": trace,
            }

        for action, next_state in successors(current, unsafe_dispatch=unsafe_dispatch):
            transition_attempts += 1
            if next_state not in parent:
                parent[next_state] = (current, action)
                queue.append(next_state)

    return {
        "result": "all_reachable_states_satisfy_invariants",
        "checked_states": len(parent),
        "transition_attempts": transition_attempts,
        "invariants": [
            "dispatch requires valid identity, policy allow, and required approval",
            "approval requires independent approver authorization",
            "enforcement verification requires a dispatched action",
            "a block claim requires verified enforcement and an audit record",
        ],
        "scope": "finite abstract model only; not proof of implementation refinement or production enforcement",
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--inject-unsafe-dispatch",
        action="store_true",
        help="introduce a deliberate policy-bypass transition and print its counterexample",
    )
    args = parser.parse_args()
    result = check_model(unsafe_dispatch=args.inject_unsafe_dispatch)
    print(json.dumps(result, indent=2, sort_keys=True))
    return 1 if result["result"] == "counterexample_found" else 0


if __name__ == "__main__":
    raise SystemExit(main())
