#!/usr/bin/env python3
"""Executable bounded invariants for the ATPECP mathematical model."""
from __future__ import annotations

import copy
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from scripts.verify_security_state_machine import check_model  # noqa: E402
import shield  # noqa: E402


def check_risk_bounds() -> bool:
    for category in shield.WEIGHTS:
        for severity in shield.SEVERITY:
            value = shield.risk_score({"category": category, "severity": severity,
                                       "novelty": 1, "asset_criticality": 1, "confidence": 1})
            if not 0 <= value <= 1:
                return False
    return True


def check_graph_contraction(decay: float = 0.65, max_weight: float = 1.0) -> dict:
    contraction_factor = decay * max_weight
    nodes = {"a": {"risk": 1.0}, "b": {"risk": 0.0}, "c": {"risk": 0.0}}
    edges = [{"source": "a", "target": "b", "weight": max_weight},
             {"source": "b", "target": "c", "weight": max_weight},
             {"source": "c", "target": "a", "weight": max_weight}]
    result = shield.propagate_risk(nodes, edges, iterations=32, decay=decay)
    return {"contraction_factor": contraction_factor, "contractive": contraction_factor < 1,
            "risk_bounded": all(0 <= value <= 1 for value in result.values())}


def check_budget_feasibility() -> dict:
    nodes = {"a": {"risk": 1.0}, "b": {"risk": 0.8}}
    controls = [{"id": "a-control", "protects": ["a"], "cost": 2, "effectiveness": 0.8, "disruption": 0.1},
                {"id": "b-control", "protects": ["b"], "cost": 2, "effectiveness": 0.7, "disruption": 0.1}]
    budget = 3
    result = shield.choose_controls(nodes, controls, budget=budget)
    return {"budget": budget, "budget_used": result["budget_used"],
            "feasible": result["budget_used"] <= budget,
            "selected_unique": len(result["selected_controls"]) == len(set(result["selected_controls"]))}


def check_audit_integrity() -> dict:
    key = b"FORMAL-INVARIANT-KEY"
    chain = shield.chained_audit([{"event": "a"}, {"event": "b"}], key)
    valid_before = shield.verify_chain(chain, key)
    tampered = copy.deepcopy(chain)
    tampered[1]["record"]["event"] = "tampered"
    return {"valid_before_tamper": valid_before,
            "tamper_detected": not shield.verify_chain(tampered, key)}


def verify() -> dict:
    graph = check_graph_contraction()
    budget = check_budget_feasibility()
    audit = check_audit_integrity()
    finite_state = check_model()
    checks = {"risk_bounds": check_risk_bounds(), "graph_contraction": graph["contractive"] and graph["risk_bounded"],
              "budget_feasibility": budget["feasible"] and budget["selected_unique"],
              "audit_integrity": audit["valid_before_tamper"] and audit["tamper_detected"],
              "finite_state_safety": finite_state["result"] == "all_reachable_states_satisfy_invariants"}
    return {"mode": "BOUNDED_FORMAL_MODEL", "checks": checks, "all_pass": all(checks.values()),
            "graph": graph, "budget": budget, "audit": audit,
            "finite_state": {"checked_states": finite_state["checked_states"],
                             "transition_attempts": finite_state["transition_attempts"]},
            "not_proven": ["P != NP or P = NP", "the general Halting Problem", "correctness of arbitrary kernel code", "truthfulness of an untrusted sensor"]}


if __name__ == "__main__":
    import json
    print(json.dumps(verify(), indent=2))
