"""Alert grouping that scales to a real scenario (tens of thousands of alerts).

correlate.py compares every pair of alerts, which is fine for the 27 synthetic ones and far too slow here.
Linking each alert to the latest earlier alert with the same key (same source IP, or same host at a minimum
level) inside the window gives the same groups as linking every such pair: two same-key alerts within the
window are always joined through the same-key alerts between them. So one pass in time order is enough.
"""

from collections import Counter, defaultdict
from math import comb


class _Sets:
    def __init__(self, n):
        self.parent = list(range(n))

    def find(self, i):
        while self.parent[i] != i:
            self.parent[i] = self.parent[self.parent[i]]
            i = self.parent[i]
        return i

    def join(self, a, b):
        self.parent[self.find(a)] = self.find(b)

    def groups(self):
        out = defaultdict(list)
        for i in range(len(self.parent)):
            out[self.find(i)].append(i)
        return sorted(out.values(), key=min)


def time_delta(alerts: list, delta_s: float) -> tuple:
    """Baseline from the AlertBERT paper: consecutive alerts closer than delta_s share a group."""
    sets, reasons = _Sets(len(alerts)), Counter()
    for i in range(1, len(alerts)):
        if (alerts[i].timestamp - alerts[i - 1].timestamp).total_seconds() <= delta_s:
            sets.join(i, i - 1)
            reasons[f"within {delta_s:.0f} s"] += 1
    return sets.groups(), reasons


def signature(a) -> tuple:
    """Suricata alerts all share Wazuh rule 86601, so the description tells them apart."""
    return a.rule_id, a.rule_description


def routine_signatures(alerts: list, share: float = 0.5) -> set:
    """Signatures that fire in at least `share` of the hours covered: the background hum of the network.

    Uses no labels, so it can run on live data the same way. A SOC would tune these rules down.
    """
    hours = defaultdict(set)
    for a in alerts:
        hours[signature(a)].add(int(a.timestamp.timestamp() // 3600))
    total = len({h for hs in hours.values() for h in hs}) or 1
    return {sig for sig, hs in hours.items() if len(hs) / total >= share}


def rules(alerts: list, window_s: float = 900, min_level: int = 4, skip_ips: set = frozenset(),
          muted: set = frozenset()) -> tuple:
    """Link alerts within window_s that share a source IP, or share a host when both are at least min_level.

    skip_ips: source addresses that say nothing (e.g. a proxy every user goes through).
    muted: signatures (see routine_signatures) whose alerts are kept but never linked.
    Alerts must be sorted by time.
    """
    sets, reasons = _Sets(len(alerts)), Counter()
    last = {}
    for i, a in enumerate(alerts):
        if muted and signature(a) in muted:
            continue
        t = a.timestamp.timestamp()
        keys = []
        if a.src_ip and a.src_ip not in skip_ips:
            keys.append(("ip", a.src_ip))
        if a.host and a.severity >= min_level:
            keys.append(("host", a.host))
        for key in keys:
            if key in last and t - last[key][1] <= window_s:
                sets.join(i, last[key][0])
                reasons["same source IP" if key[0] == "ip" else f"same host, both level >= {min_level}"] += 1
            last[key] = (i, t)
    return sets.groups(), reasons


def scores(truth: list, groups: list) -> dict:
    """Pairwise precision/recall/F1, counted from group sizes instead of looping over every pair.

    truth[i] is the true group of alert i; None means "belongs to no attack" and is its own group.
    """
    pred = {}
    for g_id, g in enumerate(groups):
        for i in g:
            pred[i] = g_id
    cells, true_sizes = Counter(), Counter()
    for i, t in enumerate(truth):
        t = t if t is not None else ("solo", i)
        cells[(pred[i], t)] += 1
        true_sizes[t] += 1
    tp = sum(comb(n, 2) for n in cells.values())
    same_pred = sum(comb(len(g), 2) for g in groups)
    same_true = sum(comb(n, 2) for n in true_sizes.values())
    p = tp / same_pred if same_pred else 1.0
    r = tp / same_true if same_true else 1.0
    return {"precision": round(p, 4), "recall": round(r, 4),
            "f1": round(2 * p * r / (p + r), 4) if p + r else 0.0}


def to_investigate(alerts: list, groups: list, min_alerts: int = 2, alone_level: int = 8,
                   muted: set = frozenset()) -> list:
    """Groups an analyst would open: two or more alerts, or one alert at alone_level or above.
    Groups made only of muted signatures are not opened."""
    return [g for g in groups
            if (len(g) >= min_alerts or alerts[g[0]].severity >= alone_level)
            and not all(signature(alerts[i]) in muted for i in g)]
