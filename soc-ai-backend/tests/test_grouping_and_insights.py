import datetime as dt

import numpy as np

from app.demo_scenarios import TACTICS, build_demo_records
from app.grouper import join_same_source_activity
from app.insights import MAX_STRONG, quick_facts, related_incidents
from app.models import CanonicalAlert, Incident
from app.seeder import _manager_cluster

T0 = dt.datetime(2026, 12, 20, 10, 0, tzinfo=dt.timezone.utc)


def _alert(sec: float, outcome: str = "failure", user: str | None = "reports") -> CanonicalAlert:
    return CanonicalAlert(
        alertId=f"a{sec}", sourceIndex="i", timestamp=(T0 + dt.timedelta(seconds=sec)).strftime("%Y-%m-%dT%H:%M:%SZ"),
        source="Wazuh", alertTypeKey="k", title="t", severity="medium", severityScore=0.5, host="h", agentId="1",
        sourceIp="192.0.2.1", user=user, outcome=outcome,
    )


def _incident(iid: str, host: str, ip: str, minute: int) -> Incident:
    ts = (T0 + dt.timedelta(minutes=minute)).strftime("%Y-%m-%dT%H:%M:%SZ")
    return Incident.model_construct(
        id=iid, title=iid, host=host, sourceIp=ip, firstSeen=ts, lastSeen=ts, targetUser=None, mergedInto=None
    )


def test_tool_switch_by_the_same_source_stays_one_group():
    ts = np.array([0.0, 5.0, 6.0, 9.0, 500.0])
    assert join_same_source_activity(np.array([0, 0, 1, 1, 2]), ts).tolist() == [0, 0, 0, 0, 2]


def test_short_cluster_inside_a_long_one_does_not_shorten_it():
    # The second cluster ends early; the third one still touches the end of the first.
    ts = np.array([0.0, 300.0, 10.0, 20.0, 400.0])
    assert len(set(join_same_source_activity(np.array([0, 0, 1, 1, 2]), ts).tolist())) == 1


def test_quick_facts_show_rhythm_accounts_and_outcome():
    regular = quick_facts([_alert(i * 300) for i in range(8)])
    assert regular == [
        "8 denemenin hepsi başarısız", "Tek kullanıcı: reports",
        "Düzenli aralıklı: iki alarm arası hep yaklaşık 5 dakika",
    ]
    attack = [_alert(i * 9, user=f"u{i}") for i in range(6)] + [_alert(90, "success", "u5")]
    assert quick_facts(attack) == [
        "6 başarısız denemeden sonra 1 başarılı", "6 farklı kullanıcı: u0, u1, u2, u3…",
        "7 alarm, toplam 2 dakika",
    ]
    assert quick_facts([]) == []


def test_follow_up_on_the_same_host_is_not_pushed_out_by_the_same_ip():
    main = _incident("main", "web", "192.0.2.1", 0)
    same_ip = [_incident(f"ip{i}", f"h{i}", "192.0.2.1", i) for i in range(9)]
    before = _incident("before", "web", "unknown", -5)
    after = _incident("after", "web", "unknown", 40)
    shown = [r["id"] for r in related_incidents(main, [main, *same_ip, before, after])]
    assert len(shown) == MAX_STRONG + 2
    assert shown[-2:] == ["after", "before"]


def test_seeded_records_carry_what_wazuh_findings_views_filter_on():
    class Metrics:
        def __init__(self, hits):
            self.hits = hits

        def search(self, *_args, **_kwargs):
            return self.hits

    hit = {"_source": {"wazuh": {"cluster": {"name": "lab", "node": "n1"}}}}
    assert _manager_cluster(Metrics([hit])) == {"name": "lab", "node": "n1"}
    assert _manager_cluster(Metrics([])) == {"name": "wazuh", "node": "manager"}
    for r in build_demo_records(T0):
        if r.rule and "mitre" in r.rule:
            assert tuple(r.rule["mitre"]["tactic"][k][0] for k in ("id", "name")) in TACTICS.values()
