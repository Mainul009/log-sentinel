from datetime import datetime, timedelta, timezone

from logsentinel.detectors import Config, run_all
from logsentinel.models import Event, Severity

T0 = datetime(2026, 12, 10, 2, 0, tzinfo=timezone.utc)


def ssh(sec, ip, user="root", ok=False):
    return Event(T0 + timedelta(seconds=sec), "ssh", ip, "success" if ok else "fail", user=user)


def web(sec, ip, path="/", status=200, ua="Mozilla/5.0"):
    return Event(T0 + timedelta(seconds=sec), "web", ip, "fail" if status >= 400 else "success",
                 method="GET", path=path, status=status, user_agent=ua)


def rules(findings):
    return sorted((f.rule, f.ip) for f in findings)


def test_quiet_log_has_no_findings():
    events = [ssh(0, "192.0.2.10", "alice"), ssh(20, "192.0.2.10", "alice", ok=True)]
    events += [web(i * 30, "192.0.2.50", "/blog") for i in range(50)]
    assert run_all(events) == []


def test_brute_force_needs_failures_inside_the_window():
    fast = [ssh(i * 5, "203.0.113.1") for i in range(5)]
    slow = [ssh(i * 600, "203.0.113.2") for i in range(5)]  # one every 10 minutes
    assert rules(run_all(fast + slow)) == [("ssh-brute-force", "203.0.113.1")]


def test_spray_is_reported_instead_of_brute_force():
    events = [ssh(i * 10, "198.51.100.1", user=f"user{i}") for i in range(6)]
    found = run_all(events)
    assert rules(found) == [("ssh-password-spray", "198.51.100.1")]
    assert found[0].details["distinct_users"] == 6


def test_success_after_failures_is_high_and_listed_first():
    events = [ssh(i * 10, "203.0.113.7", "deploy") for i in range(4)]
    events.append(ssh(60, "203.0.113.7", "deploy", ok=True))
    found = run_all(events, Config(brute_force_failures=10))
    assert rules(found) == [("ssh-success-after-failures", "203.0.113.7")]
    assert found[0].severity is Severity.HIGH
    assert found[0].details == {"user": "deploy", "failures_before": 4}


def test_success_after_old_failures_is_ignored():
    events = [ssh(i, "203.0.113.8", "deploy") for i in range(4)]
    events.append(ssh(3600, "203.0.113.8", "deploy", ok=True))
    assert run_all(events, Config(brute_force_failures=10)) == []


def test_web_scanning_by_error_count():
    events = [web(i, "198.51.100.9", f"/dir{i}/", 404) for i in range(20)]
    assert rules(run_all(events)) == [("web-scanning", "198.51.100.9")]


def test_web_scanning_by_sensitive_paths():
    events = [web(i, "203.0.113.9", p, 404) for i, p in enumerate(["/.env", "/.git/config", "/wp-login.php"])]
    found = run_all(events)
    assert rules(found) == [("web-scanning", "203.0.113.9")]
    assert found[0].details["sensitive_paths"] == ["/.env", "/.git/config", "/wp-login.php"]


def test_scanner_user_agent():
    found = run_all([web(0, "192.0.2.200", "/search?q=1", 500, "sqlmap/1.8.11#stable")])
    assert rules(found) == [("web-scanner-agent", "192.0.2.200")]
    assert found[0].details["tools"] == ["sqlmap"]
    assert found[0].to_dict()["severity"] == "low"
