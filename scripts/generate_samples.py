"""Write synthetic sample logs to samples/ so the tool can be tried without a real server.

All attacker addresses come from the documentation ranges in RFC 5737
(192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24), so they belong to no one.

Usage: python scripts/generate_samples.py
"""
from __future__ import annotations

import random
from datetime import datetime, timedelta
from pathlib import Path

OUT = Path(__file__).resolve().parent.parent / "samples"
START = datetime(2026, 12, 10, 2, 0, 0)
rng = random.Random(42)

STAFF = ["alice", "deploy", "mtasin"]
STAFF_IPS = ["192.0.2.10", "192.0.2.11"]
WORDLIST = ["root", "admin", "test", "ubuntu", "oracle", "postgres", "git", "user", "pi", "guest"]
PAGES = ["/", "/about", "/blog", "/blog/flask-tips", "/contact", "/static/app.css", "/static/app.js", "/favicon.ico"]
BROWSERS = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_6) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Safari/605.1.15",
    "Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 Mobile/15E148",
]


def ssh(ts: datetime, ok: bool, user: str, ip: str, invalid: bool = False) -> str:
    word = "Accepted" if ok else "Failed"
    who = f"invalid user {user}" if invalid else user
    return f"{ts:%b} {ts.day:>2} {ts:%H:%M:%S} web01 sshd[{rng.randint(1000, 9999)}]: {word} password for {who} from {ip} port {rng.randint(40000, 65000)} ssh2"


def web(ts: datetime, ip: str, path: str, status: int, ua: str, method: str = "GET") -> str:
    return f'{ip} - - [{ts:%d/%b/%Y:%H:%M:%S} +0000] "{method} {path} HTTP/1.1" {status} {rng.randint(200, 9000)} "-" "{ua}"'


def auth_log() -> list[tuple[datetime, str]]:
    lines = []
    # Normal staff logins through the night, with the odd typo.
    for i in range(14):
        ts = START + timedelta(minutes=rng.randint(0, 600))
        ip, user = rng.choice(STAFF_IPS), rng.choice(STAFF)
        if i % 5 == 0:
            lines.append((ts, ssh(ts, False, user, ip)))
            ts += timedelta(seconds=20)
        lines.append((ts, ssh(ts, True, user, ip)))
    # 203.0.113.45: fast brute force against root.
    t = START + timedelta(minutes=37)
    for _ in range(40):
        t += timedelta(seconds=rng.randint(2, 6))
        lines.append((t, ssh(t, False, "root", "203.0.113.45")))
    # 198.51.100.23: password spraying across a wordlist of usernames.
    t = START + timedelta(hours=2, minutes=5)
    for user in WORDLIST:
        t += timedelta(seconds=rng.randint(15, 40))
        lines.append((t, ssh(t, False, user, "198.51.100.23", invalid=user not in ("root",))))
    # 203.0.113.77: guesses deploy's password, then gets in.
    t = START + timedelta(hours=4, minutes=12)
    for _ in range(6):
        t += timedelta(seconds=rng.randint(10, 30))
        lines.append((t, ssh(t, False, "deploy", "203.0.113.77")))
    t += timedelta(seconds=25)
    lines.append((t, ssh(t, True, "deploy", "203.0.113.77")))
    # A little noise the parser should skip.
    lines.append((START + timedelta(minutes=1), f"{START:%b} {START.day:>2} 02:01:00 web01 CRON[2211]: (root) CMD (run-parts /etc/cron.hourly)"))
    return lines


def access_log() -> list[tuple[datetime, str]]:
    lines = []
    for _ in range(400):
        ts = START + timedelta(seconds=rng.randint(0, 36000))
        ip = f"192.0.2.{rng.randint(20, 120)}"
        path = rng.choice(PAGES)
        status = 404 if rng.random() < 0.03 else 200
        lines.append((ts, web(ts, ip, path, status, rng.choice(BROWSERS))))
    # 198.51.100.88: directory brute force with gobuster.
    t = START + timedelta(hours=1, minutes=20)
    for word in ["backup", "old", "dev", "test", "admin", "login", "api", "v1", "uploads", "private",
                 "db", "sql", "tmp", "logs", "secret", "staging", "cms", "panel", "dashboard", "portal",
                 "include", "vendor", "files", "data", "install"]:
        t += timedelta(seconds=1)
        status = 200 if word == "admin" else 404
        lines.append((t, web(t, "198.51.100.88", f"/{word}/", status, "gobuster/3.6")))
    # 203.0.113.9: probes for leaked secrets and admin panels.
    t = START + timedelta(hours=6, minutes=3)
    for path in ["/.env", "/.git/config", "/wp-login.php", "/phpmyadmin/", "/config.php", "/.aws/credentials"]:
        t += timedelta(seconds=rng.randint(3, 9))
        lines.append((t, web(t, "203.0.113.9", path, 404, BROWSERS[0])))
    # 192.0.2.200: sqlmap against a search form.
    t = START + timedelta(hours=7, minutes=44)
    for i in range(8):
        t += timedelta(seconds=2)
        lines.append((t, web(t, "192.0.2.200", f"/search?q=1%27%20OR%20{i}=1--", 500 if i % 3 else 200,
                             "sqlmap/1.8.11#stable (https://sqlmap.org)")))
    return lines


def write(name: str, lines: list[tuple[datetime, str]]) -> None:
    OUT.mkdir(exist_ok=True)
    lines.sort(key=lambda x: x[0])
    (OUT / name).write_text("\n".join(line for _, line in lines) + "\n", encoding="utf-8")
    print(f"wrote samples/{name} ({len(lines)} lines)")


if __name__ == "__main__":
    write("auth.log", auth_log())
    write("access.log", access_log())
