"""Build a report from findings, as JSON, Markdown or a standalone HTML page."""
from __future__ import annotations

import html
import json
from collections import Counter
from collections.abc import Sequence

from .models import Event, Finding, Severity


def summarise(events: Sequence[Event], findings: Sequence[Finding], skipped: int = 0) -> dict:
    sev = Counter(str(f.severity) for f in findings)
    flagged = Counter(f.ip for f in findings)
    return {
        "events": len(events),
        "skipped_lines": skipped,
        "ssh_events": sum(e.source == "ssh" for e in events),
        "web_events": sum(e.source == "web" for e in events),
        "findings": len(findings),
        "by_severity": {s: sev.get(s, 0) for s in ("high", "medium", "low")},
        "flagged_ips": [ip for ip, _ in flagged.most_common(10)],
    }


def to_json(summary: dict, findings: Sequence[Finding]) -> str:
    return json.dumps({"summary": summary, "findings": [f.to_dict() for f in findings]}, indent=2)


def _details(f: Finding) -> str:
    parts = []
    for k, v in f.details.items():
        if isinstance(v, list):
            v = ", ".join(map(str, v)) or "none"
        parts.append(f"{k.replace('_', ' ')}: {v}")
    return "; ".join(parts)


def to_markdown(summary: dict, findings: Sequence[Finding]) -> str:
    s = summary
    lines = [
        "# Log Sentinel report", "",
        f"Parsed **{s['events']}** events ({s['ssh_events']} SSH, {s['web_events']} web), "
        f"skipped {s['skipped_lines']} unrecognised lines.", "",
        f"Findings: **{s['findings']}** (high {s['by_severity']['high']}, "
        f"medium {s['by_severity']['medium']}, low {s['by_severity']['low']}).", "",
    ]
    if not findings:
        lines.append("No suspicious activity found.")
        return "\n".join(lines) + "\n"
    lines += ["| Severity | Rule | IP | Count | First seen | Last seen | MITRE ATT&CK | Details |",
              "|---|---|---|---|---|---|---|---|"]
    for f in findings:
        lines.append(
            f"| {f.severity} | {f.title} | {f.ip} | {f.count} | {f.first_seen:%Y-%m-%d %H:%M:%S} | "
            f"{f.last_seen:%Y-%m-%d %H:%M:%S} | {f.mitre} | {_details(f)} |"
        )
    return "\n".join(lines) + "\n"


SEV_COLOUR = {Severity.HIGH: "#b42318", Severity.MEDIUM: "#b54708", Severity.LOW: "#475467"}


def to_html(summary: dict, findings: Sequence[Finding]) -> str:
    s = summary
    e = html.escape
    rows = "".join(
        f"<tr><td><span class='sev' style='background:{SEV_COLOUR[f.severity]}'>{f.severity}</span></td>"
        f"<td>{e(f.title)}</td><td class='mono'>{e(f.ip)}</td><td class='mono'>{f.count}</td>"
        f"<td class='mono'>{f.first_seen:%Y-%m-%d %H:%M}</td><td class='mono'>{f.last_seen:%H:%M:%S}</td>"
        f"<td>{e(f.mitre)}</td><td>{e(_details(f))}</td></tr>"
        for f in findings
    ) or "<tr><td colspan='8'>No suspicious activity found.</td></tr>"
    stats = "".join(
        f"<div><dt>{label}</dt><dd>{value}</dd></div>"
        for label, value in [
            ("Events parsed", s["events"]), ("Findings", s["findings"]),
            ("High", s["by_severity"]["high"]), ("Medium", s["by_severity"]["medium"]),
            ("Low", s["by_severity"]["low"]), ("Skipped lines", s["skipped_lines"]),
        ]
    )
    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>Log Sentinel report</title>
<style>
:root{{--bg:#f7f7f5;--ink:#18181b;--line:#e4e4e7;--muted:#52525b}}
body{{margin:0;background:var(--bg);color:var(--ink);font:15px/1.5 system-ui,-apple-system,"Segoe UI",sans-serif}}
main{{max-width:1200px;margin:0 auto;padding:2rem 1rem}}
h1{{font-size:1.6rem;margin:0 0 .25rem;letter-spacing:-.01em}}
p{{color:var(--muted);margin:0 0 1.5rem}}
dl{{display:grid;grid-template-columns:repeat(auto-fit,minmax(130px,1fr));gap:1px;background:var(--line);border:1px solid var(--line);margin:0 0 1.5rem}}
dl div{{background:#fff;padding:.75rem 1rem}}dt{{color:var(--muted);font-size:.8rem}}dd{{margin:0;font:600 1.4rem ui-monospace,Menlo,monospace}}
.wrap{{overflow-x:auto;border:1px solid var(--line);background:#fff}}
table{{border-collapse:collapse;width:100%;min-width:900px}}
th,td{{text-align:left;padding:.6rem .75rem;border-bottom:1px solid var(--line);vertical-align:top}}
th{{font-size:.8rem;color:var(--muted);font-weight:600}}
.mono{{font-family:ui-monospace,Menlo,monospace;font-size:.85rem;white-space:nowrap}}
.sev{{color:#fff;border-radius:4px;padding:.1rem .45rem;font-size:.75rem;font-weight:600;text-transform:uppercase}}
</style></head><body><main>
<h1>Log Sentinel report</h1>
<p>{s['ssh_events']} SSH and {s['web_events']} web events analysed. Techniques are mapped to MITRE ATT&amp;CK.</p>
<dl>{stats}</dl>
<div class="wrap"><table><thead><tr><th>Severity</th><th>Finding</th><th>IP</th><th>Count</th><th>First seen</th><th>Last seen</th><th>MITRE ATT&amp;CK</th><th>Details</th></tr></thead>
<tbody>{rows}</tbody></table></div>
</main></body></html>
"""
