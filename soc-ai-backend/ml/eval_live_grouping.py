"""Canlı gruplama kodunu (app.grouper.group_alerts) olay bazlı AIT-ADS etiketleriyle ölçer.

`train_and_eval_alertbert.py` modeli tek başına ölçer. Canlı sistem ise alarmları önce (host, sourceIp)
kutularına ayırıyor ve eşiği `thr + 0.03` olarak kullanıyor. Bu betik doğrudan canlı fonksiyonu çağırır.

Veri: https://github.com/ait-aecid/alert-data-set -> alerts_csv/alerts_csv.zip (repoya eklenmez)
    python ml/eval_live_grouping.py --csv-dir <alerts_csv klasörü>

Sınırlar: CSV'de saldırganın kaynak IP'si yok (`ip` sütunu ajanın adresi). Bu yüzden kutular yalnızca host'a
göre oluşur. `dnsteal` günlere yayıldığı için kapsam dışı. AMiner alarmları canlı sistemde olmadığı için atılır.
"""

from __future__ import annotations

import argparse
import csv
import datetime as dt
import json
import sys
from collections import Counter
from itertools import combinations
from math import comb
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from app.grouper import detect_mixed_cluster, group_alerts, map_canonical_alert_to_token  # noqa: E402
from app.models import CanonicalAlert  # noqa: E402

TRAINED_ON = {"fox", "harrison", "russellmitchell", "santos", "shaw", "wardbeck"}
PRIV_ESC = {"attacker_change_user", "escalated_sudo_command"}
MARGIN_SEC = 1800


def load(path: Path) -> tuple[list[CanonicalAlert], dict[str, str]]:
    """Saldırı zincirinin 30 dk öncesi ile 30 dk sonrası; aynı saniye + host + imza tekrarları tek alarm."""
    rows = []
    with path.open(encoding="utf-8", newline="") as f:
        for r in csv.DictReader(f):
            # "IDS event.", Suricata alarmının fast.log üzerinden gelen kopyasıdır.
            if r["name"].startswith("AMiner") or r["name"] == "Wazuh: IDS event.":
                continue
            rows.append((int(float(r["time"])), r["name"], r["host"], r["event_label"]))
    attack = [t for t, _, _, lab in rows if lab not in ("-", "dnsteal")]
    lo, hi = min(attack) - MARGIN_SEC, max(attack) + MARGIN_SEC
    alerts, truth, seen = [], {}, set()
    for t, name, host, lab in sorted(rows):
        if not lo <= t <= hi or lab == "dnsteal" or (t, name, host) in seen:
            continue
        seen.add((t, name, host))
        source, _, title = name.partition(": ")
        aid = f"a{len(alerts):06d}"
        alerts.append(
            CanonicalAlert(
                alertId=aid,
                sourceIndex="ait-ads",
                timestamp=dt.datetime.fromtimestamp(t, dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                source="Suricata" if source == "Suricata" else "Wazuh",
                alertTypeKey=title,
                title=title.removeprefix("Alert - "),
                severity="medium",
                severityScore=0.5,
                host=host,
                agentId=host,
                sourceIp="unknown",
            )
        )
        truth[aid] = lab
    return alerts, truth


def host_gap_groups(alerts: list[CanonicalAlert], gap_sec: int = 900) -> list[list[CanonicalAlert]]:
    """Karşılaştırma için en basit yöntem: aynı host, iki alarm arası en fazla `gap_sec`."""
    groups: list[list[CanonicalAlert]] = []
    last: dict[str, tuple[float, int]] = {}
    for a in alerts:
        t = dt.datetime.fromisoformat(a.timestamp.replace("Z", "+00:00")).timestamp()
        if a.host in last and t - last[a.host][0] <= gap_sec:
            gi = last[a.host][1]
            groups[gi].append(a)
        else:
            gi = len(groups)
            groups.append([a])
        last[a.host] = (t, gi)
    return groups


def stability(alerts: list[CanonicalAlert], mode: str, model_dir: Path, drop: int = 64) -> float:
    """
    En eski `drop` alarm okunmadığında aynı grupta kalan alarm çiftlerinin oranı (Jaccard).
    AlertBERT 128'lik sabit parçalarla çalıştığı için parça sınırları kayınca gruplar değişebilir.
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
    """Bir saldırı zinciri = bir incident. Etiketsiz alarmların her biri kendi başına sayılır."""
    n_attack = sum(1 for v in truth.values() if v != "-")
    tp = same_pred = benign_mixed = with_attack = flagged = 0
    biggest = 0
    recon_groups, priv_groups = set(), set()
    for gi, g in enumerate(groups):
        labels = Counter(truth[a.alertId] for a in g)
        k = len(g) - labels["-"]
        tp += comb(k, 2)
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
    p = tp / same_pred if same_pred else 1.0
    r = tp / comb(n_attack, 2)
    return {
        "groups": len(groups),
        "attack_groups": with_attack,
        "benign_in_attack_groups": benign_mixed,
        "largest_group_attack_share": round(biggest / n_attack, 3),
        "precision": round(p, 3),
        "recall": round(r, 3),
        "f1": round(2 * p * r / (p + r), 3) if p + r else 0.0,
        "priv_esc_linked_to_recon": bool(priv_groups & recon_groups),
        "mixed_warning_on_attack_groups": f"{flagged}/{with_attack}",
    }


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--csv-dir", type=Path, required=True)
    ap.add_argument("--model-dir", type=Path, default=ROOT / "models")
    ap.add_argument("--out", type=Path, default=ROOT / "models" / "live_grouping_eval.json")
    args = ap.parse_args()
    vocab = set(json.loads((args.model_dir / "alertbert_vocab.json").read_text())["itos"])

    report: dict[str, dict] = {}
    for path in sorted(args.csv_dir.glob("*_alerts.txt")):
        scenario = path.name.removesuffix("_alerts.txt")
        alerts, truth = load(path)
        unknown = Counter(t for a in alerts if (t := map_canonical_alert_to_token(a)) not in vocab)
        methods = {
            mode: [g.alerts for g in group_alerts(alerts, mode=mode, model_dir=args.model_dir)]
            for mode in ("alertbert", "histogram", "baseline")
        }
        methods["host_gap_15min"] = host_gap_groups(alerts)
        report[scenario] = {
            "seen_in_training": scenario in TRAINED_ON,
            "alerts": len(alerts),
            "attack_alerts": sum(1 for v in truth.values() if v != "-"),
            "unknown_token_alerts": dict(unknown),
            "methods": {m: score(g, truth) for m, g in methods.items()},
            # Çift sayısı karesel büyüdüğü için yalnızca küçük senaryolarda ölçülür.
            "stability": {m: stability(alerts, m, args.model_dir) for m in ("alertbert", "histogram")}
            if len(alerts) < 1000
            else None,
        }
        print(f"\n{scenario}: {len(alerts)} alarm, {report[scenario]['attack_alerts']} saldırı, UNK={sum(unknown.values())}")
        for m, s in report[scenario]["methods"].items():
            print(f"  {m:15s} {s}")

        if report[scenario]["stability"]:
            print(f"  kararlılık (ilk 64 alarm okunmazsa): {report[scenario]['stability']}")

    print("\nOrtalama")
    means = {}
    for m in next(iter(report.values()))["methods"]:
        rows = [r["methods"][m] for r in report.values()]
        means[m] = {k: round(sum(r[k] for r in rows) / len(rows), 3)
                    for k in ("groups", "attack_groups", "benign_in_attack_groups", "largest_group_attack_share", "precision", "recall", "f1")}
        means[m]["priv_esc_linked"] = f"{sum(r['priv_esc_linked_to_recon'] for r in rows)}/{len(rows)}"
        print(f"  {m:15s} {means[m]}")
    args.out.write_text(json.dumps({"mean": means, "scenarios": report}, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
