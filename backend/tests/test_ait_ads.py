"""Tests for the AIT-ADS reader and the scalable grouping. Records below copy the dataset's shape by hand;
the real files are not in the repo."""

import json
from itertools import combinations

from investigation import ait_ads, grouping
from investigation.correlate import pairwise_scores


def _wazuh(ts, rid, level, desc, agent_ip, location="/var/log/auth.log", full_log="x", data=None, i=0):
    r = {"agent": {"ip": agent_ip, "name": "wazuh-client", "id": "1"}, "rule": {"id": rid, "level": level,
         "description": desc, "groups": []}, "@timestamp": ts, "location": location, "id": f"1.{i}",
         "full_log": full_log, "decoder": {"name": "sshd"}}
    if data:
        r["data"] = data
    return r


def _write(tmp_path, records):
    path = tmp_path / "s_wazuh.json"
    path.write_text("\n".join(json.dumps(r) for r in records), encoding="utf-8")
    return path


def test_loader_maps_fields_and_drops_copies(tmp_path):
    eve = {"src_ip": "10.0.0.9", "src_port": "4444", "dest_ip": "10.0.0.1", "dest_port": "80", "proto": "TCP",
           "alert": {"signature": "ET SCAN test"}}
    records = [
        _wazuh("2022-01-24T03:56:00.000000Z", "86601", 3, "Suricata: Alert - ET SCAN test", "10.0.0.1",
               "/var/log/suricata/eve.json", None, eve, 1),
        _wazuh("2022-01-24T03:56:00.000000Z", "20101", 6, "IDS event.", "10.0.0.1",
               "/var/log/suricata/fast.log", "copy", {"srcip": "10.0.0.9", "dstip": "10.0.0.1:80"}, 2),
        _wazuh("2022-01-24T03:57:00.000000Z", "9705", 5, "Dovecot Invalid User", "10.0.0.2", "/var/log/mail.log", "l", i=3),
        _wazuh("2022-01-24T03:57:00.000000Z", "9705", 5, "Dovecot Invalid User", "10.0.0.2", "/var/log/mail.info", "l", i=4),
        _wazuh("2022-01-24T03:57:00.000000Z", "9705", 5, "Dovecot Invalid User", "10.0.0.2", "/var/log/mail.log", "l", i=5),
    ]
    alerts, counts = ait_ads.load(_write(tmp_path, records))
    assert counts == {"read": 5, "suricata_fast_log_copies": 1, "mail_info_copies": 1, "other_duplicates": 1, "kept": 2}
    s = alerts[0]
    assert (s.source, s.src_ip, s.dest_ip, s.src_port, s.dest_port, s.host) == ("suricata", "10.0.0.9", "10.0.0.1", 4444, 80, "10.0.0.1")
    assert alerts[1].source == "wazuh" and alerts[1].severity == 5


def test_ip_with_port_is_split():
    assert ait_ads._ip_port("91.189.95.85:80") == ("91.189.95.85", 80)
    assert ait_ads._ip_port("10.0.0.1") == ("10.0.0.1", None)


def _alerts(rows):
    recs = [_wazuh(f"2022-01-24T{t}.000000Z", "1", lvl, d, host, data={"srcip": ip} if ip else None, i=i)
            for i, (t, lvl, d, host, ip) in enumerate(rows)]
    return [ait_ads.to_alert(r) for r in recs]


ROWS = [("03:00:00", 5, "a", "h1", "1.1.1.1"), ("03:05:00", 5, "a", "h1", "1.1.1.1"),
        ("03:12:00", 3, "b", "h2", "1.1.1.1"), ("03:40:00", 3, "b", "h2", "1.1.1.1"),
        ("03:41:00", 6, "c", "h3", None), ("03:50:00", 6, "c", "h3", None), ("04:30:00", 2, "noise", "h3", None)]


def test_one_pass_rules_give_the_same_groups_as_comparing_every_pair():
    alerts = _alerts(ROWS)
    fast, _ = grouping.rules(alerts, 900)
    # every pair within 900 s that shares a source IP, or a host with both alerts at level >= 4
    link = lambda x, y: abs((x.timestamp - y.timestamp).total_seconds()) <= 900 and (
        (x.src_ip and x.src_ip == y.src_ip) or (x.host == y.host and min(x.severity, y.severity) >= 4))
    parent = list(range(len(alerts)))
    def find(i):
        while parent[i] != i:
            i = parent[i]
        return i
    for a, b in combinations(range(len(alerts)), 2):
        if link(alerts[a], alerts[b]):
            parent[find(a)] = find(b)
    slow = {}
    for i in range(len(alerts)):
        slow.setdefault(find(i), []).append(i)
    assert sorted(fast) == sorted(slow.values())


def test_counted_scores_match_the_pair_loop():
    groups = [[0, 1, 2], [3], [4, 5], [6]]
    truth = ["x", "x", "y", "y", None, "z", None]
    as_dicts = [{"truth": t if t else "noise"} for t in truth]
    slow = pairwise_scores(as_dicts, groups)
    fast = grouping.scores(truth, groups)
    assert (fast["precision"], fast["recall"]) == (slow["precision"], slow["recall"])


def test_routine_signatures_are_muted_and_not_opened():
    rows = [(f"{h:02d}:00:00", 3, "hum", "h1", "2.2.2.2") for h in range(10)] + [("05:00:30", 7, "rare", "h1", "2.2.2.2")]
    alerts = sorted(_alerts(rows), key=lambda a: a.timestamp)
    muted = grouping.routine_signatures(alerts)
    assert muted == {("1", "hum")}
    groups, _ = grouping.rules(alerts, 900, muted=muted)
    assert grouping.to_investigate(alerts, groups, muted=muted) == []


def test_real_run_outputs_fit_the_contracts():
    from pathlib import Path
    from investigation.contracts import Investigation
    files = sorted((Path(__file__).parents[1] / "investigation" / "outputs" / "real").glob("*.json"))
    assert files
    for f in files:
        Investigation.model_validate(json.loads(f.read_text(encoding="utf-8")))
