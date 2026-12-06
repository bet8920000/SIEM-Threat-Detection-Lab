#!/usr/bin/env python3
"""Check synthetic capability-graph reachability for unapproved protected paths.

This validates only the supplied graph model. It does not inspect a deployment.
No network access or third-party packages are used.
"""
from __future__ import annotations
import argparse
import json
import sys
from collections import deque
from pathlib import Path


def load_graph(path: Path) -> tuple[dict[str, dict], list[dict]]:
    raw = json.loads(path.read_text(encoding="utf-8"))
    nodes = raw.get("nodes")
    edges = raw.get("edges")
    if not isinstance(nodes, list) or not isinstance(edges, list):
        raise ValueError("graph must contain 'nodes' and 'edges' arrays")
    by_id: dict[str, dict] = {}
    for i, node in enumerate(nodes):
        node_id = node.get("id")
        if not node_id or node_id in by_id:
            raise ValueError(f"node {i}: missing or duplicate id {node_id!r}")
        if not node.get("type"):
            raise ValueError(f"node {node_id}: missing type")
        by_id[node_id] = node
    for i, edge in enumerate(edges):
        if edge.get("from") not in by_id or edge.get("to") not in by_id:
            raise ValueError(f"edge {i}: dangling endpoint {edge.get('from')} -> {edge.get('to')}")
    return by_id, edges


def shortest_path(source: str, target: str, graph: dict[str, list[str]]) -> list[str] | None:
    queue = deque([source])
    parent: dict[str, str | None] = {source: None}
    while queue:
        current = queue.popleft()
        if current == target:
            path = []
            cursor: str | None = target
            while cursor is not None:
                path.append(cursor)
                cursor = parent[cursor]
            return list(reversed(path))
        for neighbor in graph.get(current, []):
            if neighbor not in parent:
                parent[neighbor] = current
                queue.append(neighbor)
    return None


def shortest_path_without_pep(source: str, target: str, graph: dict[str, list[str]], nodes: dict[str, dict]) -> list[str] | None:
    """Return a source-to-target path that has not crossed a policy enforcement point."""
    start_state = (source, nodes[source].get("type") == "policy_enforcement_point")
    queue = deque([start_state])
    parent: dict[tuple[str, bool], tuple[str, bool] | None] = {start_state: None}
    final_state = None
    while queue:
        current, passed_pep = queue.popleft()
        if current == target and not passed_pep:
            final_state = (current, passed_pep)
            break
        for neighbor in graph.get(current, []):
            next_state = (neighbor, passed_pep or nodes[neighbor].get("type") == "policy_enforcement_point")
            if next_state not in parent:
                parent[next_state] = (current, passed_pep)
                queue.append(next_state)
    if final_state is None:
        return None
    path = []
    cursor = final_state
    while cursor is not None:
        path.append(cursor[0])
        cursor = parent[cursor]
    return list(reversed(path))


def check(nodes: dict[str, dict], edges: list[dict]) -> list[str]:
    agents = sorted(node_id for node_id, node in nodes.items() if node.get("type") == "agent")
    protected = sorted(node_id for node_id, node in nodes.items() if node.get("protected") is True)
    if not agents:
        raise ValueError("graph has no nodes with type='agent'")
    if not protected:
        raise ValueError("graph has no protected=true targets")

    active: dict[str, list[str]] = {node_id: [] for node_id in nodes}
    approval_edges = 0
    for edge in edges:
        if not edge.get("enabled", True):
            continue
        if edge.get("requires_human_approval", False):
            approval_edges += 1
            continue
        active[edge["from"]].append(edge["to"])

    violations = []
    for agent in agents:
        found = False
        tools = sorted(node_id for node_id, node in nodes.items() if node.get("type") == "tool")
        for tool in tools:
            unmediated_path = shortest_path_without_pep(agent, tool, active, nodes)
            if unmediated_path:
                found = True
                violations.append(f"VIOLATION: policy-enforcement-point bypass {agent} -> {tool}: {' -> '.join(unmediated_path)}")
        for target in protected:
            path = shortest_path(agent, target, active)
            if path:
                found = True
                violations.append(f"VIOLATION: unapproved path {agent} -> {target}: {' -> '.join(path)}")
        if not found:
            print(f"PASS: {agent} has no path to a protected target without human approval")
    print(f"Protected targets checked: {len(protected)}; approval-gated edges excluded: {approval_edges}")
    return violations


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("graph", type=Path, help="JSON capability graph")
    args = parser.parse_args()
    try:
        nodes, edges = load_graph(args.graph)
        violations = check(nodes, edges)
    except (OSError, json.JSONDecodeError, ValueError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    if violations:
        print("\n".join(violations), file=sys.stderr)
        return 1
    print("Graph invariant passed for this declared synthetic model only.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
