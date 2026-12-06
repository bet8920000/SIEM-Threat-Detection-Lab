#!/usr/bin/env python3
"""ATPECP Defensive Kernel Lab — user-space reference monitor, not a Linux kernel module."""
from __future__ import annotations
import argparse, hashlib, hmac, json, math, os, signal, subprocess, sys, time
from collections import defaultdict
from pathlib import Path

WEIGHTS = {"process": 0.25, "network": 0.30, "filesystem": 0.30, "auth": 0.15}
SEVERITY = {"low": 0.25, "medium": 0.55, "high": 0.80, "critical": 1.0}

def clamp(x, lo=0.0, hi=1.0):
    return max(lo, min(hi, float(x)))

def entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = [0] * 256
    for b in data:
        counts[b] += 1
    n = len(data)
    return -sum((c/n) * math.log2(c/n) for c in counts if c)

def risk_score(event: dict) -> float:
    """Weighted, bounded event score. This is a heuristic, not a probability."""
    category = event.get("category", "process")
    base = WEIGHTS.get(category, 0.20)
    severity = SEVERITY.get(event.get("severity", "medium"), 0.55)
    novelty = clamp(event.get("novelty", 0.0))
    criticality = clamp(event.get("asset_criticality", 0.5))
    confidence = clamp(event.get("confidence", 0.5))
    raw = 0.30*base/0.30 + 0.25*severity + 0.15*novelty + 0.20*criticality + 0.10*confidence
    return round(clamp(raw), 4)

def propagate_risk(nodes: dict, edges: list, iterations=8, decay=0.65):
    """Bounded graph-risk propagation over a directed weighted asset graph."""
    risk = {k: clamp(v.get("risk", 0.0)) for k, v in nodes.items()}
    outgoing = defaultdict(list)
    for e in edges:
        if e["source"] in nodes and e["target"] in nodes:
            outgoing[e["source"]].append((e["target"], clamp(e.get("weight", 0.5))))
    for _ in range(max(1, min(int(iterations), 32))):
        nxt = dict(risk)
        for src, links in outgoing.items():
            for dst, weight in links:
                nxt[dst] = max(nxt[dst], clamp(risk[src] * weight * decay))
        risk = nxt
    return {k: round(v, 4) for k, v in risk.items()}

def choose_controls(nodes: dict, controls: list, budget: float, alpha=0.65, beta=0.20, gamma=0.15):
    """
    Greedy approximation to minimizing J = alpha*residual_risk
       + beta*control_cost + gamma*service_disruption.
    It does not solve P vs NP; it returns a deterministic heuristic.
    """
    risks = {k: clamp(v.get("risk", 0.0)) for k, v in nodes.items()}
    selected, remaining = [], list(controls)
    spent = 0.0
    def objective(rs, cost, disruption):
        residual = sum(rs.values()) / max(1, len(rs))
        return alpha*residual + beta*cost + gamma*disruption
    current = objective(risks, 0, 0)
    while remaining:
        candidates = []
        for c in remaining:
            cost = float(c.get("cost", 1))
            if spent + cost > budget:
                continue
            covered = set(c.get("protects", []))
            updated = dict(risks)
            for node in covered:
                if node in updated:
                    updated[node] *= (1 - clamp(c.get("effectiveness", 0.5)))
            new_cost = (spent + cost) / max(float(budget), 1.0)
            disruption = clamp(c.get("disruption", 0.0))
            score = objective(updated, new_cost, disruption)
            candidates.append((score, c["id"], c, updated))
        if not candidates:
            break
        score, _, chosen, updated = min(candidates, key=lambda x: (x[0], x[1]))
        if score >= current - 1e-9:
            break
        selected.append(chosen["id"])
        spent += float(chosen.get("cost", 1))
        risks = updated
        current = score
        remaining.remove(chosen)
    return {"selected_controls": selected, "estimated_residual_risk": round(sum(risks.values())/max(1,len(risks)),4),
            "budget_used": round(spent, 2), "objective": round(current, 4),
            "method": "greedy heuristic; not a proof of global optimality"}

def classify_events(events: list):
    """Detect correlated indicators in synthetic or trusted telemetry."""
    alerts = []
    by_host = defaultdict(list)
    for e in events:
        by_host[e.get("host", "unknown")].append(e)
    for host, group in by_host.items():
        fs = [e for e in group if e.get("kind") == "file_change"]
        auth = [e for e in group if e.get("kind") == "auth_failure"]
        net = [e for e in group if e.get("kind") == "network_connection"]
        proc = [e for e in group if e.get("kind") == "process_start"]
        indicators = []
        if len(fs) >= 5:
            indicators.append(f"mass_file_change:{len(fs)}")
        if len(auth) >= 5:
            indicators.append(f"auth_failure_burst:{len(auth)}")
        if len(net) >= 3 and any(x.get("rare_destination") for x in net):
            indicators.append(f"unusual_egress:{len(net)}")
        if any(x.get("unsigned_binary") for x in proc):
            indicators.append("unsigned_process")
        if indicators:
            score = clamp(0.35*min(len(fs)/10,1) + 0.25*min(len(auth)/10,1)
                          + 0.25*min(len(net)/5,1) + 0.15*bool(proc and any(x.get("unsigned_binary") for x in proc)))
            alerts.append({"host": host, "risk": round(score,4), "indicators": indicators,
                           "recommended_action": "ISOLATE_AFTER_POLICY_APPROVAL; preserve evidence"})
    return alerts

def chained_audit(records: list, key: bytes):
    """HMAC chain detects alteration of the exported audit sequence."""
    previous = "GENESIS"
    out = []
    for record in records:
        body = json.dumps(record, sort_keys=True, separators=(",", ":")).encode()
        digest = hmac.new(key, previous.encode()+b"|"+body, hashlib.sha256).hexdigest()
        out.append({"record": record, "previous": previous, "hmac_sha256": digest})
        previous = digest
    return out

def verify_chain(chain: list, key: bytes):
    previous = "GENESIS"
    for item in chain:
        body = json.dumps(item["record"], sort_keys=True, separators=(",", ":")).encode()
        expected = hmac.new(key, previous.encode()+b"|"+body, hashlib.sha256).hexdigest()
        if item.get("previous") != previous or not hmac.compare_digest(expected, item.get("hmac_sha256","")):
            return False
        previous = item["hmac_sha256"]
    return True

def run_bounded(command: list[str], timeout_seconds: float):
    """Run only an explicitly supplied lab command; kill its process group on timeout."""
    if not command:
        raise ValueError("A command is required after --")
    if os.name == "nt":
        proc = subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    else:
        proc = subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                text=True, start_new_session=True)
    try:
        out, err = proc.communicate(timeout=max(0.1, float(timeout_seconds)))
        return {"status": "completed", "returncode": proc.returncode, "stdout": out[-2000:], "stderr": err[-2000:]}
    except subprocess.TimeoutExpired:
        if os.name == "nt":
            proc.kill()
        else:
            try: os.killpg(proc.pid, signal.SIGKILL)
            except ProcessLookupError: pass
        out, err = proc.communicate()
        return {"status": "timeout_killed", "returncode": proc.returncode, "stdout": out[-2000:], "stderr": err[-2000:]}

def demo():
    # Entirely synthetic "extreme intrusion" telemetry; no network traffic or host changes.
    events = []
    for i in range(12):
        events.append({"host":"LAB-WS01","kind":"file_change","category":"filesystem","severity":"high",
                       "novelty":0.9,"asset_criticality":0.9,"confidence":0.95})
    for i in range(7):
        events.append({"host":"LAB-WS01","kind":"auth_failure","category":"auth","severity":"high"})
    for i in range(4):
        events.append({"host":"LAB-WS01","kind":"network_connection","category":"network","severity":"critical",
                       "rare_destination":True})
    events.append({"host":"LAB-WS01","kind":"process_start","category":"process","severity":"critical",
                   "unsigned_binary":True})
    alerts = classify_events(events)
    nodes = {"workstation":{"risk":0.92}, "identity":{"risk":0.20}, "file_server":{"risk":0.10},
             "backup":{"risk":0.05}, "database":{"risk":0.10}}
    edges = [{"source":"workstation","target":"identity","weight":0.9},
             {"source":"identity","target":"file_server","weight":0.95},
             {"source":"file_server","target":"backup","weight":0.8},
             {"source":"file_server","target":"database","weight":0.7}]
    propagated = propagate_risk(nodes, edges)
    graph_nodes = {k:{"risk":v} for k,v in propagated.items()}
    controls = [
        {"id":"disable_compromised_session","protects":["identity","file_server","database"],"cost":2,"effectiveness":0.8,"disruption":0.15},
        {"id":"network_segment_workstation","protects":["workstation","file_server"],"cost":2,"effectiveness":0.7,"disruption":0.25},
        {"id":"protect_backup_immutability","protects":["backup"],"cost":1,"effectiveness":0.9,"disruption":0.05},
        {"id":"block_rare_egress","protects":["workstation"],"cost":1,"effectiveness":0.6,"disruption":0.05}
    ]
    plan = choose_controls(graph_nodes, controls, budget=4)
    audit = chained_audit(alerts + [{"graph_risk":propagated},{"response_plan":plan}], b"DEMO-ONLY-KEY-CHANGE-ME")
    report = {"mode":"SIMULATED_ONLY","alerts":alerts,"propagated_graph_risk":propagated,
              "response_plan":plan,"audit_chain_valid":verify_chain(audit,b"DEMO-ONLY-KEY-CHANGE-ME"),
              "audit_records":len(audit)}
    return report

def extreme_demo():
    """Run a larger synthetic stress scenario; it never touches the host or network."""
    hosts = ["LAB-WS01", "LAB-WS02", "LAB-SRV01", "LAB-ID01", "LAB-BKP01"]
    events = []
    for host_index, host in enumerate(hosts):
        for i in range(18 + host_index * 3):
            events.append({"host": host, "kind": "file_change", "category": "filesystem",
                           "severity": "critical" if host_index == 0 else "high",
                           "novelty": 0.95, "asset_criticality": 0.85 + 0.03 * host_index,
                           "confidence": 0.97})
        for i in range(11 + host_index):
            events.append({"host": host, "kind": "auth_failure", "category": "auth",
                           "severity": "high", "novelty": 0.8, "asset_criticality": 0.8,
                           "confidence": 0.9})
        for i in range(8):
            events.append({"host": host, "kind": "network_connection", "category": "network",
                           "severity": "critical", "rare_destination": i < 6,
                           "novelty": 0.9, "asset_criticality": 0.9, "confidence": 0.95})
        events.append({"host": host, "kind": "process_start", "category": "process",
                       "severity": "critical", "unsigned_binary": True,
                       "novelty": 1.0, "asset_criticality": 0.95, "confidence": 0.98})

    nodes = {host: {"risk": round(0.72 + 0.05 * (i % 4), 4)} for i, host in enumerate(hosts)}
    edges = [{"source": hosts[i], "target": hosts[(i + 1) % len(hosts)],
              "weight": 0.88 - i * 0.04} for i in range(len(hosts))]
    alerts = classify_events(events)
    propagated = propagate_risk(nodes, edges, iterations=16, decay=0.62)
    controls = [
        {"id": "isolate_workstations", "protects": hosts[:2], "cost": 2,
         "effectiveness": 0.82, "disruption": 0.22},
        {"id": "disable_identity_sessions", "protects": [hosts[3]], "cost": 2,
         "effectiveness": 0.9, "disruption": 0.18},
        {"id": "freeze_backup_writes", "protects": [hosts[4]], "cost": 1,
         "effectiveness": 0.88, "disruption": 0.08},
        {"id": "segment_server_path", "protects": [hosts[2], hosts[4]], "cost": 2,
         "effectiveness": 0.72, "disruption": 0.2},
    ]
    plan = choose_controls({k: {"risk": v} for k, v in propagated.items()}, controls, budget=4)
    audit = chained_audit(alerts + [{"graph_risk": propagated}, {"response_plan": plan}],
                          b"EXTREME-DEMO-KEY-CHANGE-ME")
    return {
        "mode": "SIMULATED_ONLY_EXTREME",
        "event_count": len(events),
        "host_count": len(hosts),
        "alert_count": len(alerts),
        "alerts": alerts,
        "propagated_graph_risk": propagated,
        "response_plan": plan,
        "audit_chain_valid": verify_chain(audit, b"EXTREME-DEMO-KEY-CHANGE-ME"),
        "audit_records": len(audit),
        "safety_boundary": "synthetic telemetry only; no network, filesystem, privilege, or kernel actions",
    }

def main():
    p = argparse.ArgumentParser(description="ATPECP defensive user-space reference monitor")
    sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("demo", help="run synthetic extreme-intrusion scenario")
    sub.add_parser("extreme-demo", help="run a larger synthetic multi-host stress scenario")
    r = sub.add_parser("guard", help="run an explicitly supplied lab command with a timeout")
    r.add_argument("--timeout", type=float, default=2.0)
    r.add_argument("command", nargs=argparse.REMAINDER)
    args = p.parse_args()
    if args.cmd == "demo":
        print(json.dumps(demo(), indent=2))
    elif args.cmd == "extreme-demo":
        print(json.dumps(extreme_demo(), indent=2))
    else:
        cmd = args.command
        if cmd and cmd[0] == "--": cmd = cmd[1:]
        print(json.dumps(run_bounded(cmd, args.timeout), indent=2))
if __name__ == "__main__":
    main()
