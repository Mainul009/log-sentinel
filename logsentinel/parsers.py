"""Turn raw log lines into Event objects.

Two formats are supported:

* OpenSSH lines from a syslog file such as /var/log/auth.log
* Web server access logs in the Nginx/Apache "combined" format

Lines that match neither format are skipped and counted.
"""
from __future__ import annotations

import re
from collections.abc import Iterable, Iterator
from dataclasses import dataclass
from datetime import datetime, timezone

from .models import Event

SSH_RE = re.compile(
    r"^(?P<month>[A-Z][a-z]{2})\s+(?P<day>\d{1,2})\s+(?P<time>\d{2}:\d{2}:\d{2})\s+\S+\s+sshd\[\d+\]:\s+"
    r"(?P<result>Failed|Accepted)\s+(?:password|publickey|keyboard-interactive/pam)\s+for\s+"
    r"(?:invalid user\s+)?(?P<user>\S+)\s+from\s+(?P<ip>[0-9a-fA-F:.]+)\s+port\s+\d+"
)

WEB_RE = re.compile(
    r'^(?P<ip>[0-9a-fA-F:.]+)\s+\S+\s+\S+\s+\[(?P<ts>[^\]]+)\]\s+'
    r'"(?P<method>[A-Z]+)\s+(?P<path>\S+)\s+[^"]*"\s+(?P<status>\d{3})\s+\S+'
    r'(?:\s+"[^"]*"\s+"(?P<ua>[^"]*)")?'
)


@dataclass
class ParseResult:
    events: list[Event]
    skipped: int


def parse_ssh_line(line: str, year: int) -> Event | None:
    m = SSH_RE.match(line)
    if not m:
        return None
    ts = datetime.strptime(
        f"{year} {m['month']} {int(m['day'])} {m['time']}", "%Y %b %d %H:%M:%S"
    ).replace(tzinfo=timezone.utc)
    return Event(
        timestamp=ts,
        source="ssh",
        ip=m["ip"],
        user=m["user"],
        outcome="success" if m["result"] == "Accepted" else "fail",
    )


def parse_web_line(line: str) -> Event | None:
    m = WEB_RE.match(line)
    if not m:
        return None
    ts = datetime.strptime(m["ts"], "%d/%b/%Y:%H:%M:%S %z")
    status = int(m["status"])
    return Event(
        timestamp=ts,
        source="web",
        ip=m["ip"],
        method=m["method"],
        path=m["path"],
        status=status,
        user_agent=m["ua"],
        outcome="fail" if status >= 400 else "success",
    )


def parse_lines(lines: Iterable[str], year: int | None = None) -> ParseResult:
    """Parse a mix of SSH and web log lines, working out the format of each line."""
    year = year or datetime.now(timezone.utc).year
    events: list[Event] = []
    skipped = 0
    for raw in lines:
        line = raw.strip()
        if not line:
            continue
        event = parse_ssh_line(line, year) or parse_web_line(line)
        if event is None:
            skipped += 1
        else:
            events.append(event)
    events.sort(key=lambda e: e.timestamp)
    return ParseResult(events=events, skipped=skipped)


def read_files(paths: Iterable[str]) -> Iterator[str]:
    for path in paths:
        with open(path, encoding="utf-8", errors="replace") as fh:
            yield from fh
