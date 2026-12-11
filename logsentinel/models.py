"""Data types shared by the parsers, detectors and reports."""
from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import datetime
from enum import IntEnum


class Severity(IntEnum):
    LOW = 1
    MEDIUM = 2
    HIGH = 3

    def __str__(self) -> str:
        return self.name.lower()


@dataclass(frozen=True)
class Event:
    """One line of a log, reduced to the fields the detectors need."""

    timestamp: datetime
    source: str  # "ssh" or "web"
    ip: str
    outcome: str  # "fail" or "success"
    user: str | None = None
    method: str | None = None
    path: str | None = None
    status: int | None = None
    user_agent: str | None = None


@dataclass
class Finding:
    """Something a detector thinks a person should look at."""

    rule: str
    title: str
    severity: Severity
    ip: str
    first_seen: datetime
    last_seen: datetime
    count: int
    mitre: str
    details: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        data = asdict(self)
        data["severity"] = str(self.severity)
        data["first_seen"] = self.first_seen.isoformat()
        data["last_seen"] = self.last_seen.isoformat()
        return data
