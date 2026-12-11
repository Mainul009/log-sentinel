from datetime import datetime, timezone

from logsentinel.parsers import parse_lines, parse_ssh_line, parse_web_line


def test_failed_ssh_login_for_invalid_user():
    line = "Dec 10 02:37:04 web01 sshd[4242]: Failed password for invalid user admin from 203.0.113.5 port 51234 ssh2"
    e = parse_ssh_line(line, 2026)
    assert e is not None
    assert (e.source, e.ip, e.user, e.outcome) == ("ssh", "203.0.113.5", "admin", "fail")
    assert e.timestamp == datetime(2026, 12, 10, 2, 37, 4, tzinfo=timezone.utc)


def test_accepted_publickey_login_with_single_digit_day():
    line = "Dec  3 09:00:00 web01 sshd[1]: Accepted publickey for alice from 192.0.2.10 port 50000 ssh2: ED25519 SHA256:abc"
    e = parse_ssh_line(line, 2026)
    assert e is not None and e.outcome == "success" and e.user == "alice" and e.timestamp.day == 3


def test_web_combined_log_line():
    line = '198.51.100.88 - - [10/Dec/2026:03:20:01 +0000] "GET /.env HTTP/1.1" 404 153 "-" "gobuster/3.6"'
    e = parse_web_line(line)
    assert e is not None
    assert (e.ip, e.method, e.path, e.status, e.user_agent, e.outcome) == (
        "198.51.100.88", "GET", "/.env", 404, "gobuster/3.6", "fail")


def test_web_line_without_referrer_and_agent():
    e = parse_web_line('192.0.2.1 - - [10/Dec/2026:03:20:01 +0000] "POST /login HTTP/1.1" 200 10')
    assert e is not None and e.status == 200 and e.user_agent is None and e.outcome == "success"


def test_parse_lines_mixes_formats_sorts_and_counts_skipped():
    lines = [
        '192.0.2.1 - - [10/Dec/2026:05:00:00 +0000] "GET / HTTP/1.1" 200 10 "-" "curl/8"',
        "Dec 10 04:00:00 web01 sshd[1]: Failed password for root from 203.0.113.1 port 1 ssh2",
        "Dec 10 04:30:00 web01 CRON[2]: (root) CMD (true)",
        "",
        "not a log line",
    ]
    result = parse_lines(lines, year=2026)
    assert [e.source for e in result.events] == ["ssh", "web"]
    assert result.skipped == 2
