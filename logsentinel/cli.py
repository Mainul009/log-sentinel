"""Command-line entry point: logsentinel FILE [FILE ...]"""
from __future__ import annotations

import argparse
import sys
from datetime import timedelta

from . import __version__
from .detectors import Config, run_all
from .models import Severity
from .parsers import parse_lines, read_files
from .report import summarise, to_html, to_json, to_markdown

FORMATS = {"json": to_json, "markdown": to_markdown, "html": to_html}


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="logsentinel",
        description="Find brute-force logins, password spraying and web scanning in SSH and web server logs.",
    )
    p.add_argument("files", nargs="+", help="auth.log and/or access.log files (formats are detected per line)")
    p.add_argument("-f", "--format", choices=FORMATS, default="markdown", help="report format (default: markdown)")
    p.add_argument("-o", "--output", help="write the report to this file instead of the screen")
    p.add_argument("--year", type=int, help="year for syslog lines, which carry no year (default: this year)")
    p.add_argument("--window", type=int, default=10, help="detection window in minutes (default: 10)")
    p.add_argument("--brute-force", type=int, default=5, help="failed SSH logins from one IP to flag (default: 5)")
    p.add_argument("--web-errors", type=int, default=20, help="4xx/5xx responses from one IP to flag (default: 20)")
    p.add_argument("--fail-on", choices=["low", "medium", "high"],
                   help="exit with code 1 if any finding is at or above this severity (useful in CI)")
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        parsed = parse_lines(read_files(args.files), year=args.year)
    except OSError as exc:
        print(f"logsentinel: {exc}", file=sys.stderr)
        return 2

    cfg = Config(window=timedelta(minutes=args.window),
                 brute_force_failures=args.brute_force, web_errors=args.web_errors)
    findings = run_all(parsed.events, cfg)
    summary = summarise(parsed.events, findings, parsed.skipped)
    report = FORMATS[args.format](summary, findings)

    if args.output:
        with open(args.output, "w", encoding="utf-8") as fh:
            fh.write(report)
        print(f"Wrote {args.output}: {summary['findings']} findings from {summary['events']} events", file=sys.stderr)
    else:
        sys.stdout.write(report)

    if args.fail_on:
        limit = Severity[args.fail_on.upper()]
        if any(f.severity >= limit for f in findings):
            return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
