"""Canlı gruplama kodunu (app.grouper.group_alerts) ham AIT-ADS alarmları ve olay bazlı etiketlerle ölçer.

`train_and_eval_alertbert.py` modeli tek başına ölçer; bu betik doğrudan canlı fonksiyonu çağırır. LLM kullanılmaz.

Veri önce `prepare_ait_raw.py` ile hazırlanır (kaynak IP + ham log + etiket):
    python ml/eval_live_grouping.py --data-dir <hazırlanan klasör>

İki F1 verilir:
- `f1`: içinde en az bir saldırı alarmı olan çiftler sayılır. Zararsız alarmların hangisinin hangisiyle aynı olaya
  ait olduğu veride etiketli değildir, bu yüzden iki zararsız alarmın birlikte durması ne doğru ne yanlış sayılır.
- `f1_strict`: iki zararsız alarmın aynı grupta olmasını da hata sayar.

`dnsteal` günlere yayıldığı için kapsam dışıdır.
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import sys
from collections import Counter
from concurrent.futures import ProcessPoolExecutor
from itertools import combinations
from math import comb
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from app.grouper import detect_mixed_cluster, group_alerts, map_canonical_alert_to_token  # noqa: E402
from app.insights import related_incidents  # noqa: E402
from app.models import CanonicalAlert, Incident  # noqa: E402

TRAINED_ON = {"fox", "harrison", "russellmitchell", "santos", "shaw", "wardbeck"}
PRIV_ESC = {"attacker_change_user", "escalated_sudo_command"}


def load(path: Path) -> tuple[list[CanonicalAlert], dict[str, str]]:
    alerts, truth = [], {}
    for r in json.loads(path.read_text(encoding="utf-8")):
        if r["label"] == "dnsteal":
            continue
        source, _, title = r["name"].partition(": ")
        aid = f"a{len(alerts):06d}"
        alerts.append(
            CanonicalAlert(
                alertId=aid,
                sourceIndex="ait-ads",
                timestamp=dt.datetime.fromtimestamp(r["t"], dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                source="Suricata" if source == "Suricata" else "Wazuh",
                alertTypeKey=title,
                title=title.removeprefix("Alert - "),
                severity="medium",
                severityScore=0.5,
                host=r["host"],
                agentId=r["host"],
                sourceIp=r["src"] or "unknown",
                destIp=r["dst"] or None,
                user=r["user"] or None,
                category=r["category"],
                action=r["action"],
                original=r["log"],
            )
        )
        truth[aid] = r["label"]
    return alerts, truth


def entity_gap_groups(alerts: list[CanonicalAlert], gap_sec: int) -> list[list[CanonicalAlert]]:
    """Modelsiz karşılaştırma: aynı host + kaynak IP, iki alarm arası en fazla `gap_sec`."""
    groups: list[list[CanonicalAlert]] = []
    last: dict[tuple[str, str], tuple[float, int]] = {}
    for a in alerts:
        key = (a.host, a.sourceIp)
        t = dt.datetime.fromisoformat(a.timestamp.replace("Z", "+00:00")).timestamp()
        if key in last and t - last[key][0] <= gap_sec:
            gi = last[key][1]
            groups[gi].append(a)
        else:
            gi = len(groups)
            groups.append([a])
        last[key] = (t, gi)
    return groups


def stability(alerts: list[CanonicalAlert], mode: str, model_dir: Path, drop: int = 64) -> float:
    """
    En eski `drop` alarm okunmadığında aynı grupta kalan alarm çiftlerinin oranı (Jaccard).
    Sabit parçalara bölen bir yöntemde parça sınırları kayınca gruplar değişebilir.
    """
    kept = {a.alertId for a in alerts[drop:]}

    def pairs(items: list[CanonicalAlert]) -> set[tuple[str, str]]:
        out: set[tuple[str, str]] = set()
        for g in group_alerts(items, mode=mode, model_dir=model_dir):
            out.update(combinations(sorted(a.alertId for a in g.alerts if a.alertId in kept), 2))
        return out

    full, shifted = pairs(alerts), pairs(alerts[drop:])
    return round(len(full & shifted) / max(1, len(full | shifted)), 3)


def score(groups: list[list[CanonicalAlert]], truth: dict[str, str]) -> dict:
    """Bir saldırı zinciri = bir incident."""
    n_attack = sum(1 for v in truth.values() if v != "-")
    tp = touching = same_pred = benign_mixed = with_attack = flagged = 0
    biggest = 0
    recon_groups, priv_groups = set(), set()
    for gi, g in enumerate(groups):
        labels = Counter(truth[a.alertId] for a in g)
        k = len(g) - labels["-"]
        tp += comb(k, 2)
        touching += comb(k, 2) + k * labels["-"]
        same_pred += comb(len(g), 2)
        if k:
            with_attack += 1
            benign_mixed += labels["-"]
            biggest = max(biggest, k)
            flagged += detect_mixed_cluster(g)[0]
        if labels.keys() & PRIV_ESC:
            priv_groups.add(gi)
        if labels.keys() - PRIV_ESC - {"-"}:
            recon_groups.add(gi)
    p = tp / touching if touching else 1.0
    strict = tp / same_pred if same_pred else 1.0
    r = tp / comb(n_attack, 2)
    return {
        "groups": len(groups),
        "attack_groups": with_attack,
        "benign_in_attack_groups": benign_mixed,
        "largest_group_attack_share": round(biggest / n_attack, 3),
        "precision": round(p, 3),
        "recall": round(r, 3),
        "f1": round(2 * p * r / (p + r), 3) if p + r else 0.0,
        "f1_strict": round(2 * strict * r / (strict + r), 3) if strict + r else 0.0,
        "priv_esc_linked_to_recon": bool(priv_groups & recon_groups),
        "mixed_warning_on_attack_groups": f"{flagged}/{with_attack}",
    }


def chain_view(groups: list, truth: dict[str, str]) -> dict:
    """Analist en büyük saldırı olayını açınca, o olay + "ilişkili olaylar" listesi zincirin ne kadarını gösteriyor?"""
    incidents = [
        Incident.model_construct(
            id=str(i), title="", host=g.host, sourceIp=g.source_ip, mergedInto=None,
            firstSeen=g.first_seen, lastSeen=g.last_seen,
            targetUser=next((a.user for a in g.alerts if a.user), None),
        )
        for i, g in enumerate(groups)
    ]
    labels = [Counter(truth[a.alertId] for a in g.alerts) for g in groups]
    attack = [sum(c.values()) - c["-"] for c in labels]
    main = max(range(len(groups)), key=attack.__getitem__)
    shown = {main} | {int(r["id"]) for r in related_incidents(incidents[main], incidents)}
    return {
        "attack_alerts_shown": round(sum(attack[i] for i in shown) / sum(attack), 3),
        "priv_esc_shown": any(labels[i].keys() & PRIV_ESC for i in shown),
        "listed": len(shown) - 1,
    }


def evaluate(path: Path, model_dir: Path) -> tuple[str, dict]:
    vocab = set(json.loads((model_dir / "alertbert_vocab.json").read_text())["itos"])
    scenario = path.stem
    alerts, truth = load(path)
    unknown = Counter(t for a in alerts if (t := map_canonical_alert_to_token(a)) not in vocab)
    grouped = {
        mode: group_alerts(alerts, mode=mode, model_dir=model_dir)
        for mode in ("alertbert", "histogram", "baseline")
    }
    methods = {mode: [g.alerts for g in gs] for mode, gs in grouped.items()}
    methods["entity_gap_2min"] = entity_gap_groups(alerts, 120)
    methods["entity_gap_30min"] = entity_gap_groups(alerts, 1800)
    return scenario, {
        "seen_in_training": scenario in TRAINED_ON,
        "alerts": len(alerts),
        "attack_alerts": sum(1 for v in truth.values() if v != "-"),
        "unknown_token_alerts": dict(unknown),
        "methods": {m: score(g, truth) for m, g in methods.items()},
        "chain_view": chain_view(grouped["alertbert"], truth),
        # Çift sayısı karesel büyüdüğü için yalnızca küçük senaryolarda ölçülür.
        "stability": {m: stability(alerts, m, model_dir) for m in ("alertbert", "histogram")}
        if len(alerts) < 1000
        else None,
    }


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--data-dir", type=Path, required=True)
    ap.add_argument("--model-dir", type=Path, default=ROOT / "models")
    ap.add_argument("--out", type=Path, default=ROOT / "models" / "live_grouping_eval.json")
    args = ap.parse_args()

    report: dict[str, dict] = {}
    paths = sorted(args.data_dir.glob("*.json"))
    with ProcessPoolExecutor(max_workers=4) as pool:
        results = list(pool.map(evaluate, paths, [args.model_dir] * len(paths)))
    for scenario, row in results:
        report[scenario] = row
        print(f"\n{scenario}: {row['alerts']} alarm, {row['attack_alerts']} saldırı")
        for m, s in row["methods"].items():
            print(f"  {m:15s} {s}")
        print(f"  analistin gördüğü zincir: {row['chain_view']}")
        if row["stability"]:
            print(f"  kararlılık (ilk 64 alarm okunmazsa): {row['stability']}")

    means: dict[str, dict] = {}
    for part, rows_ in {
        "all": list(report.values()),
        "training": [r for r in report.values() if r["seen_in_training"]],
        "unseen": [r for r in report.values() if not r["seen_in_training"]],
    }.items():
        print(f"\nOrtalama: {part} ({len(rows_)} senaryo)")
        means[part] = {}
        for m in rows_[0]["methods"]:
            rows = [r["methods"][m] for r in rows_]
            means[part][m] = {
                k: round(sum(r[k] for r in rows) / len(rows), 3)
                for k in ("f1", "f1_strict", "precision", "recall", "largest_group_attack_share",
                          "groups", "attack_groups", "benign_in_attack_groups")
            }
            print(f"  {m:17s} {means[part][m]}")
    args.out.write_text(json.dumps({"mean": means, "scenarios": report}, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
