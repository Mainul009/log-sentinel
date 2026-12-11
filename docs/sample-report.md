# Log Sentinel report

Parsed **513** events (74 SSH, 439 web), skipped 1 unrecognised lines.

Findings: **8** (high 1, medium 5, low 2).

| Severity | Rule | IP | Count | First seen | Last seen | MITRE ATT&CK | Details |
|---|---|---|---|---|---|---|---|
| high | Successful login after repeated failures | 203.0.113.77 | 7 | 2026-12-10 06:12:23 | 2026-12-10 06:14:28 | T1078 Valid Accounts | user: deploy; failures before: 6 |
| medium | SSH brute-force attempt | 203.0.113.45 | 40 | 2026-12-10 02:37:04 | 2026-12-10 02:39:41 | T1110.001 Password Guessing | users tried: root |
| medium | Web vulnerability scanning | 198.51.100.88 | 24 | 2026-12-10 03:20:01 | 2026-12-10 03:20:25 | T1595.003 Wordlist Scanning | errors in window: 24; sensitive paths: /admin/ |
| medium | Password spraying across many accounts | 198.51.100.23 | 10 | 2026-12-10 04:05:22 | 2026-12-10 04:09:38 | T1110.003 Password Spraying | distinct users: 10; users tried: admin, git, guest, oracle, pi, postgres, root, test, ubuntu, user |
| medium | SSH brute-force attempt | 203.0.113.77 | 6 | 2026-12-10 06:12:23 | 2026-12-10 06:14:03 | T1110.001 Password Guessing | users tried: deploy |
| medium | Web vulnerability scanning | 203.0.113.9 | 6 | 2026-12-10 08:03:09 | 2026-12-10 08:03:42 | T1595.003 Wordlist Scanning | errors in window: 6; sensitive paths: /.aws/credentials, /.env, /.git/config, /config.php, /phpmyadmin/, /wp-login.php |
| low | Known scanning tool in User-Agent | 198.51.100.88 | 25 | 2026-12-10 03:20:01 | 2026-12-10 03:20:25 | T1595.002 Vulnerability Scanning | tools: gobuster |
| low | Known scanning tool in User-Agent | 192.0.2.200 | 8 | 2026-12-10 09:44:02 | 2026-12-10 09:44:16 | T1595.002 Vulnerability Scanning | tools: sqlmap |
