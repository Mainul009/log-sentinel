import json
from pathlib import Path

from fastapi.testclient import TestClient

from logsentinel.api import app
from logsentinel.cli import main

SAMPLES = Path(__file__).resolve().parent.parent / "samples"
AUTH, ACCESS = str(SAMPLES / "auth.log"), str(SAMPLES / "access.log")
client = TestClient(app)


def test_cli_finds_every_planted_attack(capsys):
    assert main([AUTH, ACCESS, "--year", "2026", "--format", "json"]) == 0
    report = json.loads(capsys.readouterr().out)
    found = {(f["rule"], f["ip"]) for f in report["findings"]}
    assert found == {
        ("ssh-success-after-failures", "203.0.113.77"),
        ("ssh-brute-force", "203.0.113.77"),
        ("ssh-brute-force", "203.0.113.45"),
        ("ssh-password-spray", "198.51.100.23"),
        ("web-scanning", "198.51.100.88"),
        ("web-scanning", "203.0.113.9"),
        ("web-scanner-agent", "198.51.100.88"),
        ("web-scanner-agent", "192.0.2.200"),
    }
    assert report["summary"]["by_severity"]["high"] == 1
    assert not any(f["ip"].startswith("192.0.2.1") and f["ip"] != "192.0.2.200" for f in report["findings"])


def test_cli_fail_on_high_returns_1(tmp_path):
    out = tmp_path / "report.html"
    assert main([AUTH, "--year", "2026", "--format", "html", "-o", str(out), "--fail-on", "high"]) == 1
    assert "Log Sentinel report" in out.read_text()


def test_cli_missing_file_returns_2():
    assert main(["no-such-file.log"]) == 2


def test_api_health():
    r = client.get("/health")
    assert r.status_code == 200 and r.json()["status"] == "ok"


def test_api_analyse_upload():
    with open(AUTH, "rb") as fh:
        r = client.post("/analyse?year=2026", files={"file": ("auth.log", fh, "text/plain")})
    assert r.status_code == 200
    body = r.json()
    assert body["summary"]["ssh_events"] > 0
    assert body["findings"][0]["severity"] == "high"


def test_api_html_report():
    with open(ACCESS, "rb") as fh:
        r = client.post("/analyse/html", files={"file": ("access.log", fh, "text/plain")})
    assert r.status_code == 200 and "text/html" in r.headers["content-type"]


def test_api_rejects_unrecognised_and_empty_files():
    r = client.post("/analyse", files={"file": ("x.log", b"hello\nworld\n", "text/plain")})
    assert r.status_code == 422
    r = client.post("/analyse", files={"file": ("x.log", b"   ", "text/plain")})
    assert r.status_code == 400
