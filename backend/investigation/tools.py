"""Read-only log search tools for the investigation agent.

The model never writes SQL. It picks a tool from a fixed menu and fills in simple arguments; this code
checks them, keeps every search inside the incident's time window and returns a few rows. Each returned row
becomes evidence with an id such as LOG-7, and every search, including one that found nothing, goes into the
ledger. "Found nothing" is weak evidence: in the ALERT-BENCH study, empty results were where agents most
often dismissed real attacks.
"""

import ipaddress
import re
import sqlite3
from datetime import datetime, timedelta

MAX_ROWS = 8
MARGIN = timedelta(minutes=30)

TOOLS = {
    "auth_events": "Login, sudo and su lines from the auth log of one host.",
    "web_requests_by_ip": "Web server requests sent by one IP address (method, path, status, user agent).",
    "network_flows_by_ip": "Network connections to or from one IP address (ports, bytes).",
    "dns_queries_by_ip": "DNS names looked up by one IP address.",
    "auth_lines_with_ip": "Auth log lines on one host that mention one IP address (logins, failures).",
    "search_text": "Auth log lines on one host that contain a word or phrase (letters, digits, spaces, - _ . / only).",
}

QUERIES = {
    "auth_events": ("SELECT ts, host, line FROM auth WHERE host = ?", ("host",)),
    "search_text": ("SELECT ts, host, line FROM auth WHERE host = ? AND instr(lower(line), lower(?)) > 0",
                    ("host", "word")),
    "auth_lines_with_ip": ("SELECT ts, host, line FROM auth WHERE host = ? AND instr(line, ?) > 0", ("host", "ip")),
    "web_requests_by_ip": ("SELECT ts, host, src_ip, method, path, status, user_agent FROM web WHERE src_ip = ?",
                           ("ip",)),
    "network_flows_by_ip": ("SELECT ts, src_ip, dest_ip, dest_port, proto, bytes FROM flow "
                            "WHERE (src_ip = ? OR dest_ip = ?)", ("ip", "ip")),
    "dns_queries_by_ip": ("SELECT ts, host, src_ip, query FROM dns WHERE src_ip = ?", ("ip",)),
}


def open_store(logs: dict) -> sqlite3.Connection:
    db = sqlite3.connect(":memory:")
    for name, rows in logs.items():
        cols = list(rows[0])
        db.execute(f"CREATE TABLE {name} ({', '.join(cols)})")
        db.executemany(f"INSERT INTO {name} VALUES ({', '.join('?' * len(cols))})", [tuple(r.values()) for r in rows])
    return db


def _window(incident: dict) -> tuple:
    fmt = "%Y-%m-%dT%H:%M:%SZ"
    start = datetime.strptime(incident["start"], fmt) - MARGIN
    end = datetime.strptime(incident["end"], fmt) + MARGIN
    return start.strftime(fmt), end.strftime(fmt)


class Ledger:
    """Everything the agent looked at, in order. The report may cite only ids recorded here."""

    def __init__(self):
        self.steps, self.evidence = [], {}

    def add(self, tool, args, rows, error=None, total=0):
        refs = []
        for row in rows:
            # The same log line can come back from two searches; it keeps its first id.
            ref = next((r for r, v in self.evidence.items() if {k: v.get(k) for k in row} == row), None)
            if ref is None:
                ref = f"LOG-{len(self.evidence) + 1}"
                self.evidence[ref] = {"tool": tool, **row}
            refs.append(ref)
        self.steps.append({"tool": tool, "args": args, "result": "error" if error else "found" if rows else "empty",
                           "rows": len(rows), "total": total, "refs": refs, **({"error": error} if error else {})})
        return refs


def _check(incident: dict, tool: str, args: dict) -> None:
    if tool not in TOOLS:
        raise ValueError(f"unknown tool {tool!r}")
    if "host" in QUERIES[tool][1] and args.get("host") not in incident["hosts"]:
        raise ValueError(f"host must be one of {incident['hosts']}")
    if "ip" in QUERIES[tool][1]:
        ipaddress.ip_address(args.get("ip", ""))  # raises ValueError
    if tool == "search_text" and not re.fullmatch(r"[\w./ -]{2,40}", args.get("word", "")):
        raise ValueError("word must be 2-40 letters, digits, spaces or - _ . /")


def arguments(tool: str, given: dict) -> dict:
    """Keep only the arguments this tool uses, so that two identical searches look identical."""
    return {n: given[n].strip() for n in dict.fromkeys(QUERIES[tool][1]) if given.get(n)} if tool in QUERIES else given


def run(db, incident: dict, tool: str, args: dict, ledger: Ledger) -> list:
    """Run one tool call. Bad arguments are recorded as an error step instead of raising."""
    args = arguments(tool, args)
    try:
        _check(incident, tool, args)
    except ValueError as exc:
        ledger.add(tool, args, [], error=str(exc))
        return []
    sql, names = QUERIES[tool]
    params = [args[n] for n in names] + list(_window(incident))
    where = f"{sql} AND ts BETWEEN ? AND ?"
    total = db.execute(f"SELECT count(*) FROM ({where})", params).fetchone()[0]
    # Only a few rows fit in the prompt. For web requests, successful ones come first: after hundreds of 404s
    # from a scan, the one request that worked is the one that matters.
    order = "ORDER BY (status >= 400), ts" if tool == "web_requests_by_ip" else "ORDER BY ts"
    cur = db.execute(f"{where} {order} LIMIT {MAX_ROWS}", params)
    cols = [c[0] for c in cur.description]
    rows = [dict(zip(cols, r)) for r in cur.fetchall()]
    ledger.add(tool, args, rows, total=total)
    return rows
