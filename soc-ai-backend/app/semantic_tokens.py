from __future__ import annotations

import re
from typing import Any

from .models import CanonicalAlert


def _slug(value: str, fallback: str = "other") -> str:
    cleaned = re.sub(r"[^a-z0-9]+", "_", value.strip().lower()).strip("_")
    return cleaned[:40] if cleaned else fallback


_SYSLOG_HOST_RE = re.compile(
    r"^(?:[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}\s+)([A-Za-z0-9][A-Za-z0-9_.-]*)\s+"
)
_BARE_HOST_PREFIX_RE = re.compile(
    r"^([A-Za-z0-9][A-Za-z0-9_.-]*)(?=\s+[A-Za-z0-9_./-]+(?:\[\d+\])?:)"
)
_HOST_LIKE_RE = re.compile(
    r"\b(?:web|mail|dns|db|app|srv|node|host|audit|cron)[-_]?\d+\b",
    re.IGNORECASE,
)


def _strip_host_from_original(original: str, host: str = "") -> str:
    """Removes hostnames from raw log text so names like 'web-01' or 'taylorcruz-mail' cannot steer token matching."""
    s = original[:240]
    s = _SYSLOG_HOST_RE.sub("", s)
    h = host.strip()
    if h:
        s = re.sub(
            rf"(?<![A-Za-z0-9]){re.escape(h)}(?![A-Za-z0-9])",
            " ",
            s,
            flags=re.IGNORECASE,
        )
    m = _BARE_HOST_PREFIX_RE.match(s)
    if m and (
        not h
        or m.group(1).lower() == h.lower()
        or "-" in m.group(1)
        or any(c.isdigit() for c in m.group(1))
    ):
        s = s[m.end() :].lstrip()
    s = _HOST_LIKE_RE.sub(" ", s)
    return s


def _classify_semantic_token(
    source: str,
    title: str,
    decoder: str = "",
    signature: str = "",
    category: str = "",
    outcome: str = "",
    action: str = "",
    original: str = "",
    host: str = "",
) -> str:
    """
    Maps raw alert metadata into a canonical semantic token shared between
    AIT-ADS (Wazuh 4.x) and live Wazuh 5.0 (WCS).

    Does NOT use rule.mitre, raw IPs, hostnames, or absolute timestamps.
    """
    src = source.lower()
    cleaned_original = _strip_host_from_original(original, host=host)
    text = f"{title} {signature} {category} {decoder} {action} {outcome} {cleaned_original}".lower()

    # Suricata network IDS tokens
    if src == "suricata":
        if "ssh" in text and ("scan" in text or "brute" in text or "inbound" in text):
            return "suricata:ssh_scan"
        if any(k in text for k in ("webshell", "web_specific", "php", "cmd.php", "shell")):
            return "suricata:web_shell"
        if any(k in text for k in ("sql", "sqli", "xss", "web attack", "web_server", "http")):
            return "suricata:web_attack"
        if any(k in text for k in ("smb", "nfs", "backup", "445", "2049")):
            return "suricata:internal_smb_scan"
        if any(k in text for k in ("nmap", "scan", "portscan", "discovery")):
            return "suricata:network_scan"
        if any(k in text for k in ("dns", "dnsteal", "exfil", "query")):
            return "suricata:dns_activity"
        if any(k in text for k in ("tls", "ssl", "certificate", "ja3")):
            return "suricata:tls_traffic"
        if any(k in text for k in ("trojan", "malware", "exploit", "shellcode", "reverse")):
            return "suricata:malware_exploit"
        if any(k in text for k in ("policy", "info", "stats", "generic", "bad traffic")):
            return "suricata:policy_noise"
        return f"suricata:{_slug(category or decoder or 'alert')}"

    # Wazuh host/app tokens
    if any(k in text for k in ("sshd", "ssh ")) or "ssh_login" in text:
        if any(k in text for k in ("accepted", "successful", "success", "opened")):
            return "wazuh:ssh_auth_success"
        if any(k in text for k in ("fail", "invalid", "error", "brute", "disconnect", "refused")):
            return "wazuh:ssh_auth_fail"
        return "wazuh:ssh_event"

    if any(k in text for k in ("dirb", "gobuster", "wpscan", "nikto", "enumeration", "wordlist")):
        return "wazuh:web_dir_scan"
    if any(k in text for k in ("webshell", "cmd.php", "upload")) and any(
        k in text for k in ("200", "post", "upload", "exec")
    ):
        return "wazuh:web_upload_exec"
    if any(k in text for k in ("404", "not found")) and any(
        k in text for k in ("nginx", "apache", "http", "web", "get ")
    ):
        return "wazuh:web_404_scan"
    if any(k in text for k in ("sql injection", "sqli", "xss", "attack")):
        return "wazuh:web_attack"
    if any(k in text for k in ("nginx", "apache", "web", "httpd")):
        return "wazuh:web_access"

    if any(k in text for k in ("sudo", "privilege", "root", "su ", "visudo", "capability")):
        return "wazuh:priv_esc"
    if any(k in text for k in ("reverse shell", "netcat", "nc ", "/dev/tcp", "meterpreter")):
        return "wazuh:reverse_shell"
    if any(k in text for k in ("service stop", "stopped", "systemd", "daemon", "killed")):
        return "wazuh:service_state"
    if any(k in text for k in ("cracking", "john", "hashcat", "shadow", "passwd")):
        return "wazuh:credential_file"
    if any(k in text for k in ("dovecot", "imap", "pop3", "postfix", "smtp", "mail")):
        return "wazuh:mail_activity"
    if any(k in text for k in ("clamav", "freshclam", "antivirus", "virus")):
        return "wazuh:av_activity"
    if any(k in text for k in ("cron", "anacron", "scheduled")):
        return "wazuh:cron_job"
    if any(k in text for k in ("auditd", "audit", "syscheck", "integrity", "fim")):
        return "wazuh:system_audit"
    if any(k in text for k in ("dns", "named", "bind", "dnsteal")):
        return "wazuh:dns_event"
    if any(k in text for k in ("pam", "authentication", "login", "logon", "session")):
        if "fail" in text or "invalid" in text:
            return "wazuh:auth_fail"
        return "wazuh:auth_event"
    if any(k in text for k in ("firewall", "iptables", "ufw", "drop", "blocked")):
        return "wazuh:firewall_event"

    # Fallback: clean decoder / category token (no raw rule IDs that break across 4.x/5.0)
    if decoder:
        return f"wazuh:dec_{_slug(decoder)}"
    if category:
        return f"wazuh:cat_{_slug(category)}"
    return f"wazuh:{_slug(title, 'generic')}"


def map_aitads_record_to_token(rec: dict[str, Any]) -> str:
    """Maps a raw AIT-ADS (Wazuh 4.x JSON) alert record to a canonical semantic token."""
    rule = rec.get("rule") or {}
    decoder = str((rec.get("decoder") or {}).get("name") or "")
    data = rec.get("data") or {}
    alert_obj = data.get("alert") or {}
    location = str(rec.get("location") or "").lower()
    is_suricata = (
        "suricata" in location
        or "eve.json" in location
        or bool(alert_obj.get("signature"))
        or "suricata" in decoder.lower()
    )
    source = "Suricata" if is_suricata else "Wazuh"
    groups = rule.get("groups") or []
    cat = str(alert_obj.get("category") or (groups[0] if groups else ""))
    return _classify_semantic_token(
        source=source,
        title=str(rule.get("description") or ""),
        decoder=decoder,
        signature=str(alert_obj.get("signature") or ""),
        category=cat,
        action=str(data.get("event_type") or ""),
        original=str(rec.get("full_log") or ""),
        host=str((rec.get("predecoder") or {}).get("hostname") or ""),
    )


def map_canonical_alert_to_token(alert: CanonicalAlert) -> str:
    """Maps a live Wazuh 5.0 CanonicalAlert to the exact same canonical semantic token space."""
    return _classify_semantic_token(
        source=alert.source,
        title=alert.title,
        decoder="",
        signature=alert.title if alert.source == "Suricata" else "",
        category=alert.category,
        outcome=alert.outcome or "",
        action=alert.action or "",
        original=alert.original,
        host=alert.host,
    )
