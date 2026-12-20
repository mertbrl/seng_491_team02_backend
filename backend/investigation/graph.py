"""What NetworkX does and does not do for alert correlation.

NetworkX stores a graph and finds its connected parts. It does not decide which alerts belong together: the
edges do, and someone has to write the rules that make them. This module compares two ways of drawing edges:

- entity_graph: the "obvious" graph from the team's proposal. Alerts, IP addresses and hosts are nodes; an
  alert is linked to every IP and host it mentions. Connected alerts form one incident.
- rule_graph: the same alerts, linked only by the rules in correlate.rule_based (time window, outside IP,
  same host at a minimum level), stored as a NetworkX graph so its reasons can be read back.

Run: python -m investigation.graph   (from the backend/ folder)
"""

import networkx as nx

from .correlate import pairwise_scores, rule_based, time_delta


def entity_graph(alerts: list) -> list:
    g = nx.Graph()
    for i, a in enumerate(alerts):
        g.add_node(("alert", i))
        g.add_edge(("alert", i), ("host", a["host"]))
        for ip in (a["src_ip"], a["dest_ip"]):
            if ip:
                g.add_edge(("alert", i), ("ip", ip))
    return [sorted(n[1] for n in part if n[0] == "alert") for part in nx.connected_components(g)]


def rule_graph(alerts: list, host_ips: dict, **rules) -> nx.Graph:
    _, edges = rule_based(alerts, host_ips=host_ips, **rules)
    g = nx.Graph()
    g.add_nodes_from(range(len(alerts)))
    for a, b, reason in edges:
        g.add_edge(a, b, reason=reason)
    return g


def groups_of(g: nx.Graph) -> list:
    return sorted((sorted(c) for c in nx.connected_components(g)), key=min)


def compare(alerts: list, host_ips: dict) -> list:
    rows = [("time only, 300 s", time_delta(alerts, 300)[0]),
            ("time only, 900 s", time_delta(alerts, 900)[0]),
            ("entity graph (IP + host links)", entity_graph(alerts)),
            ("rules in a NetworkX graph", groups_of(rule_graph(alerts, host_ips)))]
    return [{"method": name, **pairwise_scores(alerts, groups)} for name, groups in rows]


if __name__ == "__main__":
    from .scenario import HOSTS, build

    alerts = build()["alerts"]
    print(f"{'method':34} {'groups':>6} {'precision':>9} {'recall':>6} {'F1':>6} {'false merges':>12}")
    for r in compare(alerts, HOSTS):
        print(f"{r['method']:34} {r['groups']:>6} {r['precision']:>9} {r['recall']:>6} {r['f1']:>6} {r['false_merges']:>12}")
