"""Alert grouping: a time-only baseline and an explainable rule-based method.

Both build a graph (alert = node, link = edge) and return its connected components. This is what
NetworkX's connected_components would do. graph.py runs the same rules through NetworkX and compares them
with a plain entity graph.
"""

from datetime import datetime
from itertools import combinations


def _t(alert: dict) -> float:
    return datetime.strptime(alert["ts"], "%Y-%m-%dT%H:%M:%SZ").timestamp()


def _components(n: int, edges: list) -> list:
    parent = list(range(n))

    def find(i):
        while parent[i] != i:
            parent[i] = parent[parent[i]]
            i = parent[i]
        return i

    for a, b, _ in edges:
        parent[find(a)] = find(b)
    groups = {}
    for i in range(n):
        groups.setdefault(find(i), []).append(i)
    return sorted(groups.values(), key=min)


def time_delta(alerts: list, delta_s: float = 300) -> list:
    """Baseline used by the AlertBERT paper: consecutive alerts closer than delta_s share a group."""
    order = sorted(range(len(alerts)), key=lambda i: _t(alerts[i]))
    edges = [(a, b, f"within {delta_s:.0f} s") for a, b in zip(order, order[1:])
             if _t(alerts[b]) - _t(alerts[a]) <= delta_s]
    return _components(len(alerts), edges), edges


def rule_based(alerts: list, window_s: float = 900, min_level: int = 4, host_ips: dict = None) -> list:
    """Link two alerts within window_s if they share an outside IP address, or share a host and both are at
    least min_level.

    A monitored server's own address says no more than its host name, so it counts as "same host", not as a
    shared IP. Otherwise every low-level alert on a busy server would join its incident.
    Every edge keeps its reason, so an analyst can see why alerts were grouped.
    """
    own = set((host_ips or {}).values())
    edges = []
    for a, b in combinations(range(len(alerts)), 2):
        x, y = alerts[a], alerts[b]
        if abs(_t(x) - _t(y)) > window_s:
            continue
        shared_ip = ({x["src_ip"], x["dest_ip"]} & {y["src_ip"], y["dest_ip"]}) - {None} - own
        if shared_ip:
            edges.append((a, b, f"shared IP {sorted(shared_ip)[0]}"))
        elif x["host"] == y["host"] and min(x["level"], y["level"]) >= min_level:
            edges.append((a, b, f"same host {x['host']}, both level >= {min_level}"))
    return _components(len(alerts), edges), edges


def pairwise_scores(alerts: list, groups: list) -> dict:
    """Pairwise precision/recall/F1 against the 'truth' labels. Each noise alert is its own true group."""
    label = {}
    for g in groups:
        for i in g:
            label[i] = min(g)
    truth = [a["truth"] if a["truth"] != "noise" else f"noise-{i}" for i, a in enumerate(alerts)]
    tp = fp = fn = 0
    for a, b in combinations(range(len(alerts)), 2):
        same_pred, same_true = label[a] == label[b], truth[a] == truth[b]
        tp += same_pred and same_true
        fp += same_pred and not same_true
        fn += same_true and not same_pred
    p = tp / (tp + fp) if tp + fp else 1.0
    r = tp / (tp + fn) if tp + fn else 1.0
    return {"precision": round(p, 3), "recall": round(r, 3), "f1": round(2 * p * r / (p + r), 3) if p + r else 0.0,
            "groups": len(groups), "false_merges": fp, "missed_links": fn}


def incidents(alerts: list, groups: list, edges: list) -> list:
    """Groups worth investigating: two or more alerts, or one alert at level 8 or above."""
    out = []
    for g in groups:
        members = [alerts[i] for i in g]
        if len(g) < 2 and members[0]["level"] < 8:
            continue
        reasons = sorted({r for a, b, r in edges if a in g and b in g})
        out.append({
            "incident_id": f"INC-{len(out) + 1:02d}",
            "alert_ids": [m["alert_id"] for m in members],
            "hosts": sorted({m["host"] for m in members}),
            "ips": sorted({ip for m in members for ip in (m["src_ip"], m["dest_ip"]) if ip}),
            "start": members[0]["ts"], "end": members[-1]["ts"],
            "max_level": max(m["level"] for m in members),
            "correlation_reasons": reasons,
            "truth": sorted({m["truth"] for m in members}),
        })
    return out
