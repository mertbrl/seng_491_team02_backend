from __future__ import annotations

import base64
import copy
import datetime as dt
import hashlib
import uuid
from typing import Any

from .indexer_client import WazuhIndexerClient

CLUSTER = {"name": "wazuh", "node": "wazuh-manager-1"}

AGENTS = {
    "web-01": {
        "id": "001",
        "name": "web-01",
        "version": "5.0.0",
        "groups": ["default", "web"],
        "host": {
            "hostname": "web-01",
            "ip": ["10.0.1.11"],
            "architecture": "x86_64",
            "os": {
                "platform": "ubuntu",
                "name": "Ubuntu",
                "version": "24.04",
                "type": "linux",
            },
        },
    },
    "db-01": {
        "id": "002",
        "name": "db-01",
        "version": "5.0.0",
        "groups": ["default", "databases"],
        "host": {
            "hostname": "db-01",
            "ip": ["10.0.2.21"],
            "architecture": "x86_64",
            "os": {
                "platform": "ubuntu",
                "name": "Ubuntu",
                "version": "24.04",
                "type": "linux",
            },
        },
    },
}


def _fmt_ts(d: dt.datetime) -> str:
    return d.astimezone(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def _det_uuid(seed: str) -> str:
    h = hashlib.sha256(seed.encode("utf-8")).digest()[:16]
    return str(uuid.UUID(bytes=h, version=4))


def _dedup_id(event_index: str, event_doc_id: str, rule_id: str) -> str:
    key = ""
    for part in (event_index, event_doc_id, rule_id):
        key += f"{len(part.encode('utf-16-le')) // 2}:{part}"
    digest = hashlib.sha256(key.encode("utf-8")).digest()[:16]
    return base64.urlsafe_b64encode(digest).decode("ascii").rstrip("=")


def _build_finding(
    event_doc: dict[str, Any], event_index: str, event_doc_id: str, rule: dict[str, Any]
) -> dict[str, Any]:
    finding = copy.deepcopy(event_doc)
    finding.setdefault("event", {})
    finding["event"]["doc_id"] = event_doc_id
    finding["event"]["index"] = event_index
    finding.setdefault("wazuh", {})["rule"] = copy.deepcopy(rule)
    return finding


def seed_demo_scenarios(indexer: WazuhIndexerClient) -> dict[str, Any]:
    """Idempotently seeds 3 realistic WCS scenarios into Wazuh 5.0 Indexer data streams."""
    now = dt.datetime.now(dt.timezone.utc).replace(microsecond=0)
    events_created = 0
    findings_created = 0

    def push_event_and_finding(
        stream_cat: str,
        seed_key: str,
        event_doc: dict[str, Any],
        rule: dict[str, Any] | None = None,
    ) -> None:
        nonlocal events_created, findings_created
        ev_stream = f"wazuh-events-v5-{stream_cat}"
        ev_id = _dedup_id(ev_stream, seed_key, "evt")
        event_doc.setdefault("wazuh", {}).setdefault("event", {})["id"] = _det_uuid(
            seed_key
        )
        event_doc["wazuh"]["cluster"] = copy.deepcopy(CLUSTER)
        created, res = indexer.create_stream_doc(ev_stream, ev_id, event_doc)
        if created:
            events_created += 1
        actual_ev_index = (res or {}).get("_index") or f".ds-{ev_stream}-000001"
        if rule is not None:
            fnd_stream = f"wazuh-findings-v5-{stream_cat}"
            fnd_id = _dedup_id(actual_ev_index, ev_id, rule["id"])
            finding_doc = _build_finding(event_doc, actual_ev_index, ev_id, rule)
            f_created, _ = indexer.create_stream_doc(fnd_stream, fnd_id, finding_doc)
            if f_created:
                findings_created += 1

    # ------------------------------------------------------------------
    # Scenario 1: SSH Brute Force & Successful Unauthorized Login
    # ------------------------------------------------------------------
    s1_start = now - dt.timedelta(minutes=25)
    rule_ssh_fail = {
        "id": "5b2c1c0a-7a51-4c0e-9e0b-3f1f6f3c2a01",
        "title": "SSH authentication failure for an invalid user",
        "tags": ["attack.credential-access", "attack.t1110.001"],
        "level": "medium",
        "status": "stable",
        "mitre": {
            "tactic": {"id": ["TA0006"], "name": ["Credential Access"]},
            "technique": {"id": ["T1110"], "name": ["Brute Force"]},
            "subtechnique": {"id": ["T1110.001"], "name": ["Password Guessing"]},
        },
    }
    rule_ssh_success = {
        "id": "5b2c1c0a-7a51-4c0e-9e0b-3f1f6f3c2a99",
        "title": "SSH successful login following multiple failures",
        "tags": ["attack.initial-access", "attack.t1078"],
        "level": "critical",
        "status": "stable",
        "mitre": {
            "tactic": {"id": ["TA0001"], "name": ["Initial Access"]},
            "technique": {"id": ["T1078"], "name": ["Valid Accounts"]},
        },
    }
    rule_suricata_ssh = {
        "id": "suricata-2001219",
        "title": "ET SCAN Potential SSH Scan / Brute Force",
        "tags": ["suricata", "attack.credential-access", "attack.t1110"],
        "level": "high",
        "status": "stable",
        "mitre": {
            "tactic": {"id": ["TA0006"], "name": ["Credential Access"]},
            "technique": {"id": ["T1110"], "name": ["Brute Force"]},
        },
    }

    users = ["admin", "root", "deploy", "ubuntu", "svc_ops"]
    for i in range(20):
        ts = _fmt_ts(s1_start + dt.timedelta(seconds=i * 15))
        u = users[i % len(users)]
        ev = {
            "@timestamp": ts,
            "event": {
                "action": "ssh_login",
                "category": ["authentication"],
                "kind": "event",
                "outcome": "failure",
                "type": ["start"],
                "original": (
                    f"web-01 sshd[48211]: Failed password for invalid user {u} "
                    f"from 198.51.100.42 port {52000 + i} ssh2"
                ),
            },
            "process": {"name": "sshd", "pid": 48211},
            "source": {"ip": "198.51.100.42", "port": 52000 + i},
            "destination": {"ip": "10.0.1.11", "port": 22},
            "user": {"name": u},
            "related": {"ip": ["198.51.100.42", "10.0.1.11"], "user": [u]},
            "wazuh": {
                "agent": copy.deepcopy(AGENTS["web-01"]),
                "integration": {
                    "category": "access-management",
                    "name": "sshd",
                    "decoders": ["decoder/core-wazuh-message/0", "decoder/sshd/0"],
                },
                "protocol": {"location": "/var/log/auth.log", "queue": 49},
                "space": {"name": "standard"},
            },
        }
        push_event_and_finding("access-management", f"s1-ssh-fail-{i}", ev, rule_ssh_fail)

    for i in range(4):
        ts = _fmt_ts(s1_start + dt.timedelta(seconds=60 + i * 50))
        ev = {
            "@timestamp": ts,
            "event": {
                "action": "alert",
                "category": ["intrusion_detection", "network"],
                "kind": "alert",
                "outcome": "unknown",
                "type": ["info"],
                "original": (
                    f"Suricata EVE alert: ET SCAN Potential SSH Scan "
                    f"198.51.100.42:{53000 + i} -> 10.0.1.11:22 proto=TCP"
                ),
            },
            "source": {"ip": "198.51.100.42", "port": 53000 + i},
            "destination": {"ip": "10.0.1.11", "port": 22},
            "network": {"transport": "tcp"},
            "related": {"ip": ["198.51.100.42", "10.0.1.11"]},
            "wazuh": {
                "agent": copy.deepcopy(AGENTS["web-01"]),
                "integration": {
                    "category": "network-activity",
                    "name": "suricata",
                    "decoders": ["decoder/core-wazuh-message/0", "decoder/suricata/0"],
                },
                "protocol": {"location": "/var/log/suricata/eve.json", "queue": 49},
                "space": {"name": "standard"},
            },
        }
        push_event_and_finding("network-activity", f"s1-suri-{i}", ev, rule_suricata_ssh)

    # Successful login (becomes anchor finding)
    s1_success_ev = {
        "@timestamp": _fmt_ts(s1_start + dt.timedelta(seconds=330)),
        "event": {
            "action": "ssh_login",
            "category": ["authentication"],
            "kind": "event",
            "outcome": "success",
            "type": ["start"],
            "original": (
                "web-01 sshd[48299]: Accepted password for svc_ops "
                "from 198.51.100.42 port 52991 ssh2"
            ),
        },
        "process": {"name": "sshd", "pid": 48299},
        "source": {"ip": "198.51.100.42", "port": 52991},
        "destination": {"ip": "10.0.1.11", "port": 22},
        "user": {"name": "svc_ops"},
        "related": {"ip": ["198.51.100.42", "10.0.1.11"], "user": ["svc_ops"]},
        "wazuh": {
            "agent": copy.deepcopy(AGENTS["web-01"]),
            "integration": {
                "category": "access-management",
                "name": "sshd",
                "decoders": ["decoder/core-wazuh-message/0", "decoder/sshd/0"],
            },
            "protocol": {"location": "/var/log/auth.log", "queue": 49},
            "space": {"name": "standard"},
        },
    }
    push_event_and_finding(
        "access-management", "s1-ssh-success", s1_success_ev, rule_ssh_success
    )

    # Post-login system event (raw event corroborated by Log Investigation Agent)
    s1_post_ev = {
        "@timestamp": _fmt_ts(s1_start + dt.timedelta(seconds=355)),
        "event": {
            "action": "file_access",
            "category": ["file"],
            "kind": "event",
            "outcome": "success",
            "type": ["access"],
            "original": (
                "auditd: user=svc_ops src=198.51.100.42 read /etc/passwd and ~/.ssh/authorized_keys"
            ),
        },
        "source": {"ip": "198.51.100.42"},
        "user": {"name": "svc_ops"},
        "related": {"ip": ["198.51.100.42"], "user": ["svc_ops"]},
        "wazuh": {
            "agent": copy.deepcopy(AGENTS["web-01"]),
            "integration": {
                "category": "system-activity",
                "name": "auditd",
                "decoders": ["decoder/core-wazuh-message/0", "decoder/auditd/0"],
            },
            "protocol": {"location": "/var/log/audit/audit.log", "queue": 49},
            "space": {"name": "standard"},
        },
    }
    push_event_and_finding("system-activity", "s1-post-passwd", s1_post_ev, rule=None)

    # ------------------------------------------------------------------
    # Scenario 2: Web Directory Scan (dirb) & Webshell Upload
    # ------------------------------------------------------------------
    s2_start = now - dt.timedelta(minutes=50)
    rule_dirb = {
        "id": "5b2c1c0a-7a51-4c0e-9e0b-3f1f6f3c2b10",
        "title": "Web directory enumeration attempt (dirb)",
        "tags": ["attack.reconnaissance", "attack.t1595.003"],
        "level": "medium",
        "status": "stable",
        "mitre": {
            "tactic": {"id": ["TA0043"], "name": ["Reconnaissance"]},
            "technique": {"id": ["T1595"], "name": ["Active Scanning"]},
            "subtechnique": {"id": ["T1595.003"], "name": ["Wordlist Scanning"]},
        },
    }
    rule_webshell = {
        "id": "suricata-2024891",
        "title": "ET WEB_SPECIFIC_APPS PHP Webshell Upload / Execution Attempt",
        "tags": ["suricata", "attack.persistence", "attack.t1505.003"],
        "level": "high",
        "status": "stable",
        "mitre": {
            "tactic": {"id": ["TA0003"], "name": ["Persistence"]},
            "technique": {"id": ["T1505"], "name": ["Server Software Component"]},
            "subtechnique": {"id": ["T1505.003"], "name": ["Web Shell"]},
        },
    }

    paths = ["/admin", "/backup", "/.env", "/wp-login.php", "/phpmyadmin", "/config.bak", "/test"]
    for i in range(35):
        ts = _fmt_ts(s2_start + dt.timedelta(seconds=i * 6))
        p = f"{paths[i % len(paths)]}_{i}"
        ev = {
            "@timestamp": ts,
            "event": {
                "action": "http_request",
                "category": ["web"],
                "kind": "event",
                "outcome": "failure",
                "type": ["access"],
                "original": (
                    f'203.0.113.17 - - "GET {p} HTTP/1.1" 404 162 "-" "dirb/2.22"'
                ),
            },
            "source": {"ip": "203.0.113.17", "port": 44000 + i},
            "destination": {"ip": "10.0.1.11", "port": 80},
            "http": {"request": {"method": "GET"}, "response": {"status_code": 404}},
            "url": {"original": p, "path": p},
            "user_agent": {"original": "dirb/2.22"},
            "related": {"ip": ["203.0.113.17", "10.0.1.11"]},
            "wazuh": {
                "agent": copy.deepcopy(AGENTS["web-01"]),
                "integration": {
                    "category": "applications",
                    "name": "nginx",
                    "decoders": ["decoder/core-wazuh-message/0", "decoder/nginx-access/0"],
                },
                "protocol": {"location": "/var/log/nginx/access.log", "queue": 49},
                "space": {"name": "standard"},
            },
        }
        push_event_and_finding("applications", f"s2-dirb-{i}", ev, rule_dirb)

    # HTTP 200 webshell POST
    s2_upload = {
        "@timestamp": _fmt_ts(s2_start + dt.timedelta(seconds=240)),
        "event": {
            "action": "http_request",
            "category": ["web"],
            "kind": "event",
            "outcome": "success",
            "type": ["access"],
            "original": (
                '203.0.113.17 - - "POST /uploads/cmd.php HTTP/1.1" 200 1842 "-" "curl/8.5.0"'
            ),
        },
        "source": {"ip": "203.0.113.17", "port": 44901},
        "destination": {"ip": "10.0.1.11", "port": 80},
        "http": {"request": {"method": "POST"}, "response": {"status_code": 200}},
        "url": {"original": "/uploads/cmd.php", "path": "/uploads/cmd.php"},
        "user_agent": {"original": "curl/8.5.0"},
        "related": {"ip": ["203.0.113.17", "10.0.1.11"]},
        "wazuh": {
            "agent": copy.deepcopy(AGENTS["web-01"]),
            "integration": {
                "category": "applications",
                "name": "nginx",
                "decoders": ["decoder/core-wazuh-message/0", "decoder/nginx-access/0"],
            },
            "protocol": {"location": "/var/log/nginx/access.log", "queue": 49},
            "space": {"name": "standard"},
        },
    }
    push_event_and_finding("applications", "s2-upload-200", s2_upload, rule_webshell)

    for i in range(3):
        ts = _fmt_ts(s2_start + dt.timedelta(seconds=245 + i * 20))
        ev = {
            "@timestamp": ts,
            "event": {
                "action": "alert",
                "category": ["intrusion_detection", "network"],
                "kind": "alert",
                "outcome": "unknown",
                "type": ["info"],
                "original": (
                    f"Suricata EVE alert: PHP Webshell /uploads/cmd.php?c=whoami "
                    f"203.0.113.17 -> 10.0.1.11:80"
                ),
            },
            "source": {"ip": "203.0.113.17", "port": 45000 + i},
            "destination": {"ip": "10.0.1.11", "port": 80},
            "network": {"transport": "tcp"},
            "related": {"ip": ["203.0.113.17", "10.0.1.11"]},
            "wazuh": {
                "agent": copy.deepcopy(AGENTS["web-01"]),
                "integration": {
                    "category": "network-activity",
                    "name": "suricata",
                    "decoders": ["decoder/core-wazuh-message/0", "decoder/suricata/0"],
                },
                "protocol": {"location": "/var/log/suricata/eve.json", "queue": 49},
                "space": {"name": "standard"},
            },
        }
        push_event_and_finding("network-activity", f"s2-suri-{i}", ev, rule_webshell)

    # ------------------------------------------------------------------
    # Scenario 3: Scheduled Internal Backup Scan (False Positive baseline)
    # ------------------------------------------------------------------
    s3_start = now - dt.timedelta(minutes=35)
    rule_internal_scan = {
        "id": "suricata-2009582",
        "title": "Internal SMB/NFS scheduled backup port scan",
        "tags": ["suricata", "attack.discovery", "attack.t1046"],
        "level": "low",
        "status": "stable",
        "mitre": {
            "tactic": {"id": ["TA0007"], "name": ["Discovery"]},
            "technique": {"id": ["T1046"], "name": ["Network Service Discovery"]},
        },
    }

    # Historical baseline events (1-5 days ago) so Agent 2 finds real recurring baseline!
    for day in range(1, 6):
        hist_ts = _fmt_ts(s3_start - dt.timedelta(days=day))
        hist_ev = {
            "@timestamp": hist_ts,
            "event": {
                "action": "flow",
                "category": ["network"],
                "kind": "event",
                "outcome": "success",
                "type": ["connection"],
                "original": (
                    f"Suricata EVE flow: scheduled backup job 10.0.1.25 -> 10.0.2.21:445 FIN (day-{day})"
                ),
            },
            "source": {"ip": "10.0.1.25", "port": 51000 + day},
            "destination": {"ip": "10.0.2.21", "port": 445},
            "network": {"transport": "tcp"},
            "related": {"ip": ["10.0.1.25", "10.0.2.21"]},
            "wazuh": {
                "agent": copy.deepcopy(AGENTS["db-01"]),
                "integration": {
                    "category": "network-activity",
                    "name": "suricata",
                    "decoders": ["decoder/core-wazuh-message/0", "decoder/suricata/0"],
                },
                "protocol": {"location": "/var/log/suricata/eve.json", "queue": 49},
                "space": {"name": "standard"},
            },
        }
        push_event_and_finding("network-activity", f"s3-hist-{day}", hist_ev, rule=None)

    for i in range(12):
        ts = _fmt_ts(s3_start + dt.timedelta(seconds=i * 18))
        port = 445 if i % 2 == 0 else 2049
        ev = {
            "@timestamp": ts,
            "event": {
                "action": "alert",
                "category": ["intrusion_detection", "network"],
                "kind": "alert",
                "outcome": "success",
                "type": ["connection"],
                "original": (
                    f"Suricata EVE alert: Internal backup host 10.0.1.25 -> 10.0.2.21:{port} scan"
                ),
            },
            "source": {"ip": "10.0.1.25", "port": 54000 + i},
            "destination": {"ip": "10.0.2.21", "port": port},
            "network": {"transport": "tcp"},
            "related": {"ip": ["10.0.1.25", "10.0.2.21"]},
            "wazuh": {
                "agent": copy.deepcopy(AGENTS["db-01"]),
                "integration": {
                    "category": "network-activity",
                    "name": "suricata",
                    "decoders": ["decoder/core-wazuh-message/0", "decoder/suricata/0"],
                },
                "protocol": {"location": "/var/log/suricata/eve.json", "queue": 49},
                "space": {"name": "standard"},
            },
        }
        push_event_and_finding(
            "network-activity", f"s3-scan-{i}", ev, rule_internal_scan
        )

    indexer.refresh("wazuh-events-v5-*,wazuh-findings-v5-*")
    return {
        "eventsCreated": events_created,
        "findingsCreated": findings_created,
    }
