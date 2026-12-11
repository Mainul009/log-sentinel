"""Detection rules.

Each rule looks at the events from one IP address and returns a Finding when the
behaviour crosses a threshold inside a time window. Thresholds live in Config so
they can be tuned from the command line without touching the rules.
"""
from __future__ import annotations

from collections import defaultdict
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from datetime import timedelta

from .models import Event, Finding, Severity

SENSITIVE_PATHS = (
    "/.env", "/.git", "/wp-login.php", "/wp-admin", "/xmlrpc.php", "/phpmyadmin",
    "/admin", "/server-status", "/config.php", "/.aws", "/actuator", "/cgi-bin",
)

SCANNER_AGENTS = ("sqlmap", "nikto", "nmap", "masscan", "zgrab", "gobuster", "dirbuster", "wpscan", "nuclei")


@dataclass
class Config:
    window: timedelta = timedelta(minutes=10)
    brute_force_failures: int = 5
    spray_users: int = 5
    success_after_failures: int = 3
    web_errors: int = 20
    sensitive_paths: int = 3
    sensitive_list: Sequence[str] = field(default=SENSITIVE_PATHS)
    scanner_agents: Sequence[str] = field(default=SCANNER_AGENTS)


def _by_ip(events: Sequence[Event], source: str) -> dict[str, list[Event]]:
    groups: dict[str, list[Event]] = defaultdict(list)
    for e in events:
        if e.source == source:
            groups[e.ip].append(e)
    return groups


def _busiest_window(
    events: Sequence[Event], window: timedelta, key: Callable[[Event], object] | None = None
) -> tuple[int, int, int]:
    """Slide a time window over sorted events.

    Returns (best_size, start_index, end_index). With key, size counts distinct
    key values instead of events.
    """
    best = (0, 0, 0)
    start = 0
    for end in range(len(events)):
        while events[end].timestamp - events[start].timestamp > window:
            start += 1
        chunk = events[start : end + 1]
        size = len({key(e) for e in chunk}) if key else len(chunk)
        if size > best[0]:
            best = (size, start, end)
    return best


def brute_force(events: Sequence[Event], cfg: Config) -> list[Finding]:
    findings = []
    for ip, evs in _by_ip(events, "ssh").items():
        fails = [e for e in evs if e.outcome == "fail"]
        if not fails:
            continue
        size, s, e = _busiest_window(fails, cfg.window)
        if size >= cfg.brute_force_failures:
            users = sorted({f.user for f in fails[s : e + 1] if f.user})
            findings.append(Finding(
                rule="ssh-brute-force", title="SSH brute-force attempt",
                severity=Severity.MEDIUM, ip=ip,
                first_seen=fails[s].timestamp, last_seen=fails[e].timestamp, count=size,
                mitre="T1110.001 Password Guessing",
                details={"users_tried": users[:10]},
            ))
    return findings


def password_spray(events: Sequence[Event], cfg: Config) -> list[Finding]:
    findings = []
    for ip, evs in _by_ip(events, "ssh").items():
        fails = [e for e in evs if e.outcome == "fail" and e.user]
        if not fails:
            continue
        size, s, e = _busiest_window(fails, cfg.window, key=lambda ev: ev.user)
        if size >= cfg.spray_users:
            users = sorted({f.user for f in fails[s : e + 1]})
            findings.append(Finding(
                rule="ssh-password-spray", title="Password spraying across many accounts",
                severity=Severity.MEDIUM, ip=ip,
                first_seen=fails[s].timestamp, last_seen=fails[e].timestamp, count=size,
                mitre="T1110.003 Password Spraying",
                details={"distinct_users": size, "users_tried": users[:10]},
            ))
    return findings


def success_after_failures(events: Sequence[Event], cfg: Config) -> list[Finding]:
    """A login that works after a run of failures from the same IP may mean a guessed password."""
    findings = []
    for ip, evs in _by_ip(events, "ssh").items():
        for i, ev in enumerate(evs):
            if ev.outcome != "success":
                continue
            prior = [p for p in evs[:i] if p.outcome == "fail" and ev.timestamp - p.timestamp <= cfg.window]
            if len(prior) >= cfg.success_after_failures:
                findings.append(Finding(
                    rule="ssh-success-after-failures", title="Successful login after repeated failures",
                    severity=Severity.HIGH, ip=ip,
                    first_seen=prior[0].timestamp, last_seen=ev.timestamp, count=len(prior) + 1,
                    mitre="T1078 Valid Accounts",
                    details={"user": ev.user, "failures_before": len(prior)},
                ))
                break
    return findings


def web_scanning(events: Sequence[Event], cfg: Config) -> list[Finding]:
    findings = []
    for ip, evs in _by_ip(events, "web").items():
        errors = [e for e in evs if e.status and e.status >= 400]
        probes = [e for e in evs if e.path and e.path.lower().startswith(tuple(cfg.sensitive_list))]
        err_size, s, e = _busiest_window(errors, cfg.window) if errors else (0, 0, 0)
        distinct_probes = sorted({p.path for p in probes})
        if err_size >= cfg.web_errors or len(distinct_probes) >= cfg.sensitive_paths:
            hits = errors[s : e + 1] if err_size >= cfg.web_errors else probes
            findings.append(Finding(
                rule="web-scanning", title="Web vulnerability scanning",
                severity=Severity.MEDIUM, ip=ip,
                first_seen=hits[0].timestamp, last_seen=hits[-1].timestamp, count=len(hits),
                mitre="T1595.003 Wordlist Scanning",
                details={"errors_in_window": err_size, "sensitive_paths": distinct_probes[:10]},
            ))
    return findings


def scanner_user_agent(events: Sequence[Event], cfg: Config) -> list[Finding]:
    findings = []
    for ip, evs in _by_ip(events, "web").items():
        hits = [e for e in evs if e.user_agent and any(a in e.user_agent.lower() for a in cfg.scanner_agents)]
        if hits:
            tools = sorted({a for e in hits for a in cfg.scanner_agents if a in e.user_agent.lower()})
            findings.append(Finding(
                rule="web-scanner-agent", title="Known scanning tool in User-Agent",
                severity=Severity.LOW, ip=ip,
                first_seen=hits[0].timestamp, last_seen=hits[-1].timestamp, count=len(hits),
                mitre="T1595.002 Vulnerability Scanning",
                details={"tools": tools},
            ))
    return findings


RULES = (brute_force, password_spray, success_after_failures, web_scanning, scanner_user_agent)


def run_all(events: Sequence[Event], cfg: Config | None = None) -> list[Finding]:
    cfg = cfg or Config()
    findings = [f for rule in RULES for f in rule(events, cfg)]
    # A spray is also many failures from one IP; report it once, as the more specific finding.
    sprayers = {f.ip for f in findings if f.rule == "ssh-password-spray"}
    findings = [f for f in findings if not (f.rule == "ssh-brute-force" and f.ip in sprayers)]
    findings.sort(key=lambda f: (-f.severity, f.first_seen))
    return findings
