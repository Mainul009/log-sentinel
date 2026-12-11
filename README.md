# Log Sentinel

[![CI](https://github.com/Mainul009/log-sentinel/actions/workflows/ci.yml/badge.svg)](https://github.com/Mainul009/log-sentinel/actions/workflows/ci.yml)
![Python](https://img.shields.io/badge/python-3.10%2B-blue)
![License](https://img.shields.io/badge/license-MIT-green)

Log Sentinel reads SSH and web server logs and reports the attacks hidden in them: brute-force logins, password spraying, a guessed password that worked, directory scanning and known attack tools. Every finding is mapped to a [MITRE ATT&CK](https://attack.mitre.org/) technique.

It runs as a command-line tool, as an HTTP API (FastAPI) and as a Docker container, and it can fail a CI pipeline when it finds something serious.

![Sample HTML report](docs/report.png)

## What it detects

| Rule | What triggers it (defaults) | Severity | MITRE ATT&CK |
|---|---|---|---|
| `ssh-brute-force` | 5 or more failed SSH logins from one IP within 10 minutes | medium | T1110.001 Password Guessing |
| `ssh-password-spray` | One IP failing against 5 or more different usernames within 10 minutes | medium | T1110.003 Password Spraying |
| `ssh-success-after-failures` | A successful login from an IP that failed 3 or more times in the 10 minutes before | **high** | T1078 Valid Accounts |
| `web-scanning` | 20 or more 4xx/5xx responses to one IP within 10 minutes, or requests for 3 or more sensitive paths (`/.env`, `/.git`, `/wp-login.php`, ...) | medium | T1595.003 Wordlist Scanning |
| `web-scanner-agent` | A User-Agent naming a scanning tool (sqlmap, nikto, gobuster, nuclei, ...) | low | T1595.002 Vulnerability Scanning |

A password spray is also a run of failures, so it is reported once, as a spray, rather than twice.

## Quick start

```bash
git clone https://github.com/Mainul009/log-sentinel.git
cd log-sentinel
python -m venv .venv && source .venv/bin/activate   # Windows: .venv\Scripts\activate
pip install -e ".[dev]"

logsentinel samples/auth.log samples/access.log --year 2026
```

The `samples/` folder holds synthetic logs made by `scripts/generate_samples.py`. They contain normal traffic plus seven planted attacks, and every attacker address comes from the RFC 5737 documentation ranges, so none of them belong to anyone. The output for them is in [docs/sample-report.md](docs/sample-report.md).

### Command-line options

```
logsentinel FILE [FILE ...] [-f markdown|json|html] [-o OUTPUT] [--year YEAR]
            [--window MINUTES] [--brute-force N] [--web-errors N] [--fail-on low|medium|high]
```

- Formats are detected line by line, so an `auth.log` and an `access.log` can be passed together.
- Syslog lines carry no year; `--year` sets it (default: this year).
- `--fail-on high` exits with code 1 when a high-severity finding appears, so the tool can gate a CI job or a cron alert.

```bash
logsentinel /var/log/auth.log -f html -o report.html
logsentinel access.log -f json | jq '.findings[] | select(.severity=="high")'
```

## HTTP API

```bash
uvicorn logsentinel.api:app --reload
```

| Method | Path | Description |
|---|---|---|
| GET | `/health` | Liveness check |
| POST | `/analyse` | Upload a log file (multipart field `file`, up to 5 MB); returns the summary and findings as JSON |
| POST | `/analyse/html` | Same, returned as an HTML report |

Interactive documentation is served at `/docs`.

```bash
curl -F "file=@samples/auth.log" "http://127.0.0.1:8000/analyse?year=2026"
```

The API returns `400` for an empty file, `413` for a file over 5 MB and `422` when no line is recognised.

## Docker

```bash
docker build -t logsentinel .
docker run -p 8000:8000 logsentinel
```

The image runs as an unprivileged user and has a health check on `/health`.

## Deploying to Azure Container Apps

With the [Azure CLI](https://learn.microsoft.com/cli/azure/install-azure-cli) installed and signed in:

```bash
az containerapp up \
  --name logsentinel \
  --resource-group logsentinel-rg \
  --location uksouth \
  --source . \
  --ingress external \
  --target-port 8000
```

This builds the image from the Dockerfile in Azure, creates the resource group and Container Apps environment if they do not exist, and prints the public URL. Delete everything afterwards with `az group delete --name logsentinel-rg`.

## How it works

```
log files ──► parsers.py ──► Event objects ──► detectors.py ──► Findings ──► report.py ──► Markdown / JSON / HTML
                (regex,          (time, IP,       (sliding time                       ▲
                 per line)        user, status)     window per IP)        cli.py / api.py
```

- **parsers.py** matches each line against an OpenSSH pattern and an Nginx/Apache combined-log pattern, and skips (and counts) anything else.
- **detectors.py** groups events by IP and slides a time window over them, so 5 failures in 30 seconds are flagged and 5 failures spread over a day are not. Thresholds live in one `Config` object.
- **report.py** turns findings into a summary and one of three formats.
- **cli.py** and **api.py** are thin layers over the same functions, and the core package has no third-party dependencies.

## Tests and CI

```bash
pytest -q        # 20 tests: parsers, every rule, CLI exit codes, API errors
ruff check .
```

GitHub Actions runs the linter and tests on Python 3.10 and 3.12, writes the sample report into the job summary, then builds the Docker image and calls the running API.

## Limitations

- Thresholds are fixed numbers, not a baseline learned from each server's normal traffic.
- Only OpenSSH and combined-format web logs are parsed; Windows event logs and JSON logs are not.
- Files are read whole, so very large logs should be split first.

## Ideas for next steps

- Read logs continuously (`tail -f`) and send alerts to a webhook.
- Look up flagged IPs against a threat-intelligence feed such as AbuseIPDB.
- Parse Windows Security events (4625 failed logons) and Azure sign-in logs.

## Licence

MIT. See [LICENSE](LICENSE).
