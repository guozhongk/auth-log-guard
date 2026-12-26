"""Core parsing and detection logic (no I/O beyond strings)."""
from __future__ import annotations

import re
from collections import Counter, defaultdict
from dataclasses import asdict, dataclass, field
from datetime import datetime, timedelta

MONTHS = {m: i + 1 for i, m in enumerate(
    ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"])}

_SYSLOG_RE = re.compile(
    r"^(?P<mon>[A-Z][a-z]{2})\s+(?P<day>\d{1,2})\s+(?P<clock>\d{2}:\d{2}:\d{2})"
    r"\s+\S+\s+sshd(?:\[\d+\])?:\s+(?P<msg>.*)$")
_ISO_RE = re.compile(
    r"^(?P<stamp>\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2})"
    r"(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?\s+\S+\s+sshd(?:\[\d+\])?:\s+(?P<msg>.*)$")
_FAILED_RE = re.compile(
    r"^Failed (?:password|publickey) for (?:invalid user )?(?P<user>\S+) "
    r"from (?P<ip>\S+) port \d+")
_ACCEPTED_RE = re.compile(
    r"^Accepted (?P<method>password|publickey) for (?P<user>\S+) "
    r"from (?P<ip>\S+) port \d+")


@dataclass
class AuthEvent:
    timestamp: datetime
    kind: str            # "failed" | "accepted"
    username: str
    ip: str
    method: str = "password"

    def to_dict(self):
        d = asdict(self)
        d["timestamp"] = self.timestamp.isoformat()
        return d


@dataclass
class Alert:
    kind: str            # "ip" | "account"
    key: str
    count: int           # failures inside the worst window
    total_failures: int
    window_start: datetime
    window_end: datetime
    usernames: list = field(default_factory=list)
    ips: list = field(default_factory=list)

    def to_dict(self):
        d = asdict(self)
        d["window_start"] = self.window_start.isoformat()
        d["window_end"] = self.window_end.isoformat()
        return d


def parse_line(line: str, year: int | None = None) -> AuthEvent | None:
    """Parse one sshd log line; return None for unrelated lines."""
    line = line.strip()
    ts = None
    m = _ISO_RE.match(line)
    if m:
        ts = datetime.fromisoformat(m.group("stamp").replace(" ", "T"))
        msg = m.group("msg")
    else:
        m = _SYSLOG_RE.match(line)
        if not m or m.group("mon") not in MONTHS:
            return None
        year = year or datetime.now().year
        hh, mm, ss = (int(x) for x in m.group("clock").split(":"))
        ts = datetime(year, MONTHS[m.group("mon")], int(m.group("day")), hh, mm, ss)
        msg = m.group("msg")
    f = _FAILED_RE.match(msg)
    if f:
        return AuthEvent(ts, "failed", f.group("user"), f.group("ip"))
    a = _ACCEPTED_RE.match(msg)
    if a:
        return AuthEvent(ts, "accepted", a.group("user"), a.group("ip"), a.group("method"))
    return None


def parse_log(text: str, year: int | None = None) -> list[AuthEvent]:
    events = [e for line in text.splitlines() if (e := parse_line(line, year=year))]
    return sorted(events, key=lambda e: e.timestamp)


def _worst_window(events, window: timedelta):
    """Return (count, start_event, end_event) for the densest sliding window."""
    best = (0, None, None)
    left = 0
    for right, ev in enumerate(events):
        while ev.timestamp - events[left].timestamp > window:
            left += 1
        count = right - left + 1
        if count > best[0]:
            best = (count, events[left], ev)
    return best


def detect_alerts(events, threshold=5, window_seconds=300,
                  allow_ips=(), allow_users=()) -> list[Alert]:
    """Flag IPs and accounts with >= threshold failures inside any window."""
    if threshold < 1:
        raise ValueError("threshold must be >= 1")
    allow_ips, allow_users = set(allow_ips), set(allow_users)
    failures = [e for e in events if e.kind == "failed"
                and e.ip not in allow_ips and e.username not in allow_users]
    window = timedelta(seconds=window_seconds)
    alerts = []
    for kind, key_fn in (("ip", lambda e: e.ip), ("account", lambda e: e.username)):
        groups = defaultdict(list)
        for e in failures:
            groups[key_fn(e)].append(e)
        for key, group in groups.items():
            count, start, end = _worst_window(group, window)
            if count >= threshold:
                in_window = [e for e in group if start.timestamp <= e.timestamp <= end.timestamp]
                alerts.append(Alert(
                    kind=kind, key=key, count=count, total_failures=len(group),
                    window_start=start.timestamp, window_end=end.timestamp,
                    usernames=sorted({e.username for e in in_window}),
                    ips=sorted({e.ip for e in in_window})))
    return sorted(alerts, key=lambda a: (-a.count, a.kind, a.key))


def suspicious_successes(events, threshold=5, window_seconds=300,
                         allow_ips=(), allow_users=()) -> list[dict]:
    """Accepted logins from an IP that had many failures just before."""
    allow_ips, allow_users = set(allow_ips), set(allow_users)
    failures = [e for e in events if e.kind == "failed"]
    out = []
    for e in events:
        if e.kind != "accepted" or e.ip in allow_ips or e.username in allow_users:
            continue
        prior = [f for f in failures if f.ip == e.ip
                 and e.timestamp - timedelta(seconds=window_seconds) <= f.timestamp < e.timestamp]
        if len(prior) >= threshold:
            out.append({**e.to_dict(), "prior_failures_from_ip": len(prior)})
    return out


def build_report(events, threshold=5, window_seconds=300,
                 allow_ips=(), allow_users=()) -> dict:
    failed = [e for e in events if e.kind == "failed"]
    accepted = [e for e in events if e.kind == "accepted"]
    alerts = detect_alerts(events, threshold, window_seconds, allow_ips, allow_users)
    return {
        "total_events": len(events),
        "failed_logins": len(failed),
        "accepted_logins": len(accepted),
        "unique_source_ips": len({e.ip for e in events}),
        "unique_usernames": len({e.username for e in events}),
        "top_source_ips": Counter(e.ip for e in failed).most_common(10),
        "top_targeted_users": Counter(e.username for e in failed).most_common(10),
        "threshold": threshold,
        "window_seconds": window_seconds,
        "alerts": [a.to_dict() for a in alerts],
        "suspicious_successes": suspicious_successes(
            events, threshold, window_seconds, allow_ips, allow_users),
    }


def render_text(report: dict) -> str:
    lines = [
        "SSH auth log report",
        "===================",
        f"Events parsed : {report['total_events']}",
        f"Failed logins : {report['failed_logins']}",
        f"Accepted      : {report['accepted_logins']}",
        f"Unique IPs    : {report['unique_source_ips']}",
        f"Unique users  : {report['unique_usernames']}",
        "",
        f"Alerts (>= {report['threshold']} failures within "
        f"{report['window_seconds']}s): {len(report['alerts'])}",
    ]
    for a in report["alerts"]:
        lines.append(
            f"  [{a['kind']}] {a['key']}: {a['count']} failures "
            f"{a['window_start']} .. {a['window_end']} "
            f"(users={','.join(a['usernames'])} ips={','.join(a['ips'])})")
    if report["suspicious_successes"]:
        lines.append("")
        lines.append("Suspicious successes (accepted after many failures from same IP):")
        for s in report["suspicious_successes"]:
            lines.append(f"  {s['timestamp']} user={s['username']} ip={s['ip']} "
                         f"prior_failures={s['prior_failures_from_ip']}")
    if report["top_source_ips"]:
        lines.append("")
        lines.append("Top failing source IPs:")
        lines += [f"  {ip}: {n}" for ip, n in report["top_source_ips"]]
    return "\n".join(lines) + "\n"
