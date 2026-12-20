"""Read AIT-ADS (https://zenodo.org/records/8263181) into the shared Alert schema.

The data is not in the repo (96 MB zipped, 2.9 GB unzipped). Download ait_ads.zip and labels.csv, unzip the
scenario you need, and point AIT_ADS_DIR (or the --data argument) at that folder.

What the files look like (russellmitchell, checked by hand):
- <scenario>_wazuh.json holds one Wazuh alert per line, Suricata alerts included. Suricata alerts arrive
  twice: from eve.json (decoder "json", rule 86601, full detail) and from fast.log (decoder "snort",
  rules 20100/20101, a one-line copy). Dovecot alerts are also written twice, to mail.log and mail.info.
- labels.csv gives only the start and end time of each attack phase. Every alert in that window gets the
  phase name, including routine ones (ClamAV updates, mail logins). Event-level labels need AIT-LDSv2.
"""

import csv
import json
from datetime import datetime, timezone
from pathlib import Path

from .contracts import Alert

SURICATA_COPY = "/var/log/suricata/fast.log"
MAIL_COPY = "/var/log/mail.info"


def _ip_port(value):
    """'91.189.95.85:80' -> ('91.189.95.85', 80)."""
    if not value:
        return None, None
    host, sep, port = value.rpartition(":")
    if sep and port.isdigit() and host.count(".") == 3:
        return host, int(port)
    return value, None


def _int(value):
    return int(value) if value not in (None, "") and str(value).isdigit() else None


def to_alert(r: dict) -> Alert:
    data = r.get("data", {})
    location = r.get("location", "")
    dest_ip, dest_port = _ip_port(data.get("dest_ip") or data.get("dstip"))
    return Alert(
        event_id=r["id"],
        timestamp=r["@timestamp"],
        source="suricata" if "/suricata/" in location else "wazuh",
        host=r["agent"].get("ip"),
        src_ip=data.get("src_ip") or data.get("srcip"),
        dest_ip=dest_ip,
        src_port=_int(data.get("src_port")),
        dest_port=_int(data.get("dest_port")) or dest_port,
        protocol=data.get("proto") or data.get("protocol"),
        event_type=(r.get("decoder") or {}).get("name"),
        rule_id=r["rule"]["id"],
        rule_description=r["rule"]["description"],
        severity=r["rule"]["level"],
        raw_event=r,
    )


def load(path, keep_copies: bool = False) -> tuple:
    """Return (alerts sorted by time, counts of what was read and dropped)."""
    alerts, seen = [], set()
    counts = {"read": 0, "suricata_fast_log_copies": 0, "mail_info_copies": 0, "other_duplicates": 0}
    with open(path, encoding="utf-8") as f:
        for line in f:
            r = json.loads(line)
            counts["read"] += 1
            location = r.get("location", "")
            if not keep_copies:
                if location == SURICATA_COPY:
                    counts["suricata_fast_log_copies"] += 1
                    continue
                if location == MAIL_COPY:
                    counts["mail_info_copies"] += 1
                    continue
                key = (r["@timestamp"], r["agent"].get("ip"), r["rule"]["id"], r.get("full_log"),
                       json.dumps(r.get("data"), sort_keys=True))
                if key in seen:
                    counts["other_duplicates"] += 1
                    continue
                seen.add(key)
            alerts.append(to_alert(r))
    alerts.sort(key=lambda a: a.timestamp)
    counts["kept"] = len(alerts)
    return alerts, counts


def phases(labels_csv, scenario: str) -> list:
    with open(labels_csv, newline="") as f:
        return [(row["attack"], float(row["start"]), float(row["end"]))
                for row in csv.DictReader(f) if row["scenario"] == scenario]


def phase_of(alert: Alert, spans: list) -> str:
    t = alert.timestamp.timestamp()
    for name, start, end in spans:
        if start <= t <= end:
            return name
    return "-"


def find_data(arg=None) -> Path:
    import os
    path = Path(arg or os.environ.get("AIT_ADS_DIR", ""))
    if not (path / "labels.csv").exists():
        raise SystemExit("AIT-ADS not found: pass --data <folder with labels.csv and <scenario>_wazuh.json>")
    return path


def utc(ts: float) -> str:
    return datetime.fromtimestamp(ts, timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
