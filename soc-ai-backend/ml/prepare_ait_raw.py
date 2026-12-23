"""Ham AIT-ADS Wazuh alarmlarını olay bazlı etiketlerle birleştirir; `eval_live_grouping.py` girdisidir.

Etiketli CSV'de kaynak IP ve ham log yok, ham JSON'da ise etiket yok. İkisi (saniye, kural adı, ajan IP'si)
üzerinden eşlenir. Çıktı büyüktür ve repoya eklenmez.
    python ml/prepare_ait_raw.py --raw-dir ../data/ait_ads/raw --csv-dir <alerts_csv> --out-dir <klasör> [senaryo ...]
"""

from __future__ import annotations

import argparse
import csv
import datetime as dt
import json
from collections import Counter, defaultdict
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

MARGIN_SEC = 1800


def prepare(scenario: str, raw_dir: Path, csv_dir: Path, out_dir: Path) -> str:
    rows = []
    with (csv_dir / f"{scenario}_alerts.txt").open(encoding="utf-8", newline="") as f:
        for r in csv.DictReader(f):
            # AMiner canlı sistemde yok; "IDS event." Suricata alarmının ikinci kopyasıdır.
            if not r["name"].startswith("AMiner") and r["name"] != "Wazuh: IDS event.":
                rows.append((int(float(r["time"])), r["name"], r["ip"], r["host"], r["event_label"]))
    attack = [r[0] for r in rows if r[4] not in ("-", "dnsteal")]
    lo, hi = min(attack) - MARGIN_SEC, max(attack) + MARGIN_SEC
    labels: dict[tuple, Counter] = defaultdict(Counter)
    hosts = {}
    for t, name, ip, host, label in rows:
        if lo <= t <= hi:
            labels[(t, name, ip)][label] += 1
            hosts[ip] = host
    days = {dt.datetime.fromtimestamp(x, dt.timezone.utc).strftime("%Y-%m-%d") for x in range(lo, hi + 1, 600)}

    out, unmatched, used, seen = [], 0, set(), set()
    with (raw_dir / f"{scenario}_wazuh.json").open(encoding="utf-8") as f:
        for line in f:
            at = line.rfind('"@timestamp"')
            if at >= 0 and line[at : at + 40].split('"')[3][:10] not in days:
                continue
            rec = json.loads(line)
            t = int(dt.datetime.fromisoformat(rec["@timestamp"].replace("Z", "+00:00")).timestamp())
            if not lo <= t <= hi:
                continue
            data = rec.get("data") or {}
            alert = data.get("alert") or {}
            rule = rec["rule"]
            sig = alert.get("signature")
            name = f"Suricata: Alert - {sig}" if sig else f"Wazuh: {rule['description']}"
            if name == "Wazuh: IDS event.":
                continue
            key = (t, name, rec["agent"].get("ip"))
            if key not in labels:
                unmatched += 1
                continue
            used.add(key)
            src = data.get("srcip") or data.get("src_ip") or ""
            # Aynı saniye + kural + host + kaynak tek alarm sayılır.
            if (key, src) in seen:
                continue
            seen.add((key, src))
            out.append({
                "t": t, "name": name, "host": hosts[key[2]], "src": src,
                "label": labels[key].most_common(1)[0][0],
                "dst": data.get("dest_ip") or data.get("dstip") or "",
                "user": data.get("dstuser") or data.get("srcuser") or "",
                "category": alert.get("category") or (rule.get("groups") or ["other"])[0],
                "action": data.get("event_type"), "log": (rec.get("full_log") or "")[:400],
            })
    out.sort(key=lambda r: (r["t"], r["name"], r["host"], r["src"]))
    (out_dir / f"{scenario}.json").write_text(json.dumps(out), encoding="utf-8")
    return f"{scenario}: {len(out)} alarm; {len(used)}/{len(labels)} etiket anahtarı eşleşti, {unmatched} ham alarm etiketsiz"


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--raw-dir", type=Path, required=True)
    ap.add_argument("--csv-dir", type=Path, required=True)
    ap.add_argument("--out-dir", type=Path, required=True)
    ap.add_argument("scenarios", nargs="*")
    a = ap.parse_args()
    names = a.scenarios or sorted(p.name.removesuffix("_alerts.txt") for p in a.csv_dir.glob("*_alerts.txt"))
    a.out_dir.mkdir(parents=True, exist_ok=True)
    with ProcessPoolExecutor(max_workers=8) as pool:
        for line in pool.map(prepare, names, *([d] * len(names) for d in (a.raw_dir, a.csv_dir, a.out_dir))):
            print(line)


if __name__ == "__main__":
    main()
