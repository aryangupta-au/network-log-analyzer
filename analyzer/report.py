"""Summary statistics plus JSON and standalone HTML report generation.

The HTML report is a single self-contained file: inline CSS, no external
assets, no JavaScript.  All log-derived text is HTML-escaped -- log files
are attacker-controlled input, so an unescaped user-agent would otherwise
be a stored-XSS vector in the report itself.
"""

from __future__ import annotations

import html
import json
from collections import Counter
from datetime import datetime
from pathlib import Path
from typing import Any, Optional

from .models import SEVERITIES, Event, Finding

TOOL_NAME = "Network Log Analyser"


def summarise(events: list[Event], findings: list[Finding]) -> dict[str, Any]:
    """Compute the summary statistics shown in CLI output and reports."""
    timestamps = [e.timestamp for e in events if e.timestamp]
    ip_counts = Counter(e.ip for e in events if e.ip)
    failed_ip_counts = Counter(e.ip for e in events if e.ip and e.is_login_failure)
    user_counts = Counter(e.user for e in events if e.user)
    timeline = Counter(
        e.timestamp.strftime("%Y-%m-%d %H:00") for e in events if e.timestamp)
    by_hour_of_day = Counter(e.timestamp.hour for e in events if e.timestamp)
    severity_counts = Counter(f.severity for f in findings)

    # Overall risk: driven by the worst finding, nudged up by volume of
    # high/critical findings.  Deliberately simple and explainable.
    if findings:
        worst = max(f.score for f in findings)
        serious = sum(1 for f in findings if f.severity in ("high", "critical"))
        overall_risk = min(100, worst + min(10, 2 * max(0, serious - 1)))
    else:
        overall_risk = 0

    return {
        "total_events": len(events),
        "events_by_format": dict(sorted(Counter(e.source_format for e in events).items())),
        "events_by_type": dict(sorted(Counter(e.event_type for e in events).items())),
        "login_successes": sum(1 for e in events if e.is_login_success),
        "login_failures": sum(1 for e in events if e.is_login_failure),
        "unique_ips": len(ip_counts),
        "unique_users": len(user_counts),
        "top_ips": [{"ip": ip, "events": n} for ip, n in ip_counts.most_common(10)],
        "top_failed_login_ips": [
            {"ip": ip, "failures": n} for ip, n in failed_ip_counts.most_common(10)],
        "top_users": [{"user": u, "events": n} for u, n in user_counts.most_common(10)],
        "timeline_by_hour": [
            {"hour": hour, "events": timeline[hour]} for hour in sorted(timeline)],
        "events_by_hour_of_day": [
            {"hour": h, "events": by_hour_of_day.get(h, 0)} for h in range(24)],
        "http_status_counts": dict(sorted(
            (str(k), v) for k, v in Counter(
                e.status for e in events if e.status).items())),
        "total_findings": len(findings),
        "findings_by_severity": {s: severity_counts.get(s, 0) for s in SEVERITIES},
        "findings_by_rule": dict(sorted(Counter(f.rule_id for f in findings).items())),
        "overall_risk_score": overall_risk,
        "first_event": min(timestamps).isoformat() if timestamps else None,
        "last_event": max(timestamps).isoformat() if timestamps else None,
    }


def build_report(events: list[Event], findings: list[Finding],
                 sources: Optional[list[str]] = None) -> dict[str, Any]:
    """Assemble the full report document (the JSON structure)."""
    return {
        "tool": TOOL_NAME,
        "generated_at": datetime.now().isoformat(timespec="seconds"),
        "sources": sources or [],
        "summary": summarise(events, findings),
        "findings": [f.to_dict() for f in findings],
    }


def write_json_report(report: dict[str, Any], path: str | Path) -> Path:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    return path


# --------------------------------------------------------------------------
# HTML rendering
# --------------------------------------------------------------------------

_SEVERITY_COLOURS = {
    "critical": "#b91c1c", "high": "#ea580c",
    "medium": "#d97706", "low": "#2563eb",
}

_CSS = """
:root { color-scheme: light; }
* { box-sizing: border-box; }
body { margin:0; font-family:-apple-system,'Segoe UI',Roboto,Helvetica,Arial,sans-serif;
  background:#f1f5f9; color:#0f172a; line-height:1.5; }
header { background:linear-gradient(120deg,#0b2a4a,#0e7490); color:#fff;
  padding:2rem clamp(1rem,5vw,3rem); }
header h1 { margin:0 0 .25rem; font-size:1.7rem; }
header p { margin:0; opacity:.85; font-size:.95rem; }
main { max-width:1100px; margin:0 auto; padding:1.5rem clamp(1rem,4vw,2rem) 3rem; }
.cards { display:grid; grid-template-columns:repeat(auto-fit,minmax(150px,1fr));
  gap:1rem; margin-bottom:1.5rem; }
.card { background:#fff; border:1px solid #e2e8f0; border-radius:12px; padding:1rem; }
.card .value { font-size:1.8rem; font-weight:700; }
.card .label { color:#64748b; font-size:.85rem; text-transform:uppercase;
  letter-spacing:.04em; }
section { background:#fff; border:1px solid #e2e8f0; border-radius:12px;
  padding:1.25rem; margin-bottom:1.5rem; overflow-x:auto; }
h2 { margin-top:0; font-size:1.2rem; }
table { border-collapse:collapse; width:100%; font-size:.92rem; }
th,td { text-align:left; padding:.5rem .6rem; border-bottom:1px solid #e2e8f0;
  vertical-align:top; }
th { color:#475569; font-size:.8rem; text-transform:uppercase; letter-spacing:.04em; }
.badge { display:inline-block; color:#fff; border-radius:999px; padding:.1rem .6rem;
  font-size:.78rem; font-weight:600; text-transform:capitalize; }
code,pre { font-family:ui-monospace,Consolas,monospace; font-size:.82rem; }
pre { background:#0f172a; color:#e2e8f0; border-radius:8px; padding:.75rem;
  overflow-x:auto; white-space:pre-wrap; word-break:break-all; }
.bar-row { display:flex; align-items:center; gap:.6rem; font-size:.85rem; margin:.2rem 0; }
.bar-row .hour { width:9.5rem; color:#475569; font-family:ui-monospace,monospace; }
.bar-track { flex:1; background:#e2e8f0; border-radius:4px; height:.9rem; }
.bar-fill { background:#0e7490; border-radius:4px; height:100%; min-width:2px; }
.muted { color:#64748b; }
footer { text-align:center; color:#64748b; font-size:.85rem; padding-bottom:2rem; }
"""


def _esc(value: Any) -> str:
    return html.escape("" if value is None else str(value))


def render_html_report(report: dict[str, Any]) -> str:
    summary = report["summary"]
    findings = report["findings"]
    sev = summary["findings_by_severity"]

    cards = [
        (summary["total_events"], "Events analysed"),
        (summary["login_failures"], "Failed logins"),
        (summary["login_successes"], "Successful logins"),
        (summary["unique_ips"], "Unique IPs"),
        (summary["total_findings"], "Findings"),
        (f'{summary["overall_risk_score"]}/100', "Overall risk score"),
    ]
    cards_html = "".join(
        f'<div class="card"><div class="value">{_esc(v)}</div>'
        f'<div class="label">{_esc(label)}</div></div>'
        for v, label in cards)

    severity_html = " ".join(
        f'<span class="badge" style="background:{_SEVERITY_COLOURS[s]}">'
        f'{s}: {sev[s]}</span>' for s in ("critical", "high", "medium", "low"))

    if findings:
        rows = []
        for f in findings:
            evidence = ""
            if f["evidence"]:
                evidence = "<pre>" + "\n".join(_esc(e) for e in f["evidence"]) + "</pre>"
            rows.append(
                "<tr>"
                f'<td><span class="badge" style="background:{_SEVERITY_COLOURS[f["severity"]]}">'
                f'{_esc(f["severity"])}</span><br><span class="muted">{f["score"]}/100</span></td>'
                f'<td><strong>{_esc(f["title"])}</strong><br>{_esc(f["description"])}'
                f'<br><span class="muted">Rule: <code>{_esc(f["rule_id"])}</code> · '
                f'Count: {f["count"]} · First: {_esc(f["first_seen"] or "-")} · '
                f'Last: {_esc(f["last_seen"] or "-")}</span>{evidence}</td>'
                f'<td>{_esc(f["ip"] or "-")}</td>'
                f'<td>{_esc(f["user"] or "-")}</td>'
                "</tr>")
        findings_html = (
            "<table><thead><tr><th>Severity</th><th>Finding</th><th>IP</th>"
            "<th>User</th></tr></thead><tbody>" + "".join(rows) + "</tbody></table>")
    else:
        findings_html = "<p>No findings. No rule triggered on this data.</p>"

    def simple_table(headers: list[str], rows: list[list[Any]]) -> str:
        if not rows:
            return '<p class="muted">No data.</p>'
        head = "".join(f"<th>{_esc(h)}</th>" for h in headers)
        body = "".join(
            "<tr>" + "".join(f"<td>{_esc(c)}</td>" for c in row) + "</tr>"
            for row in rows)
        return f"<table><thead><tr>{head}</tr></thead><tbody>{body}</tbody></table>"

    top_ips_html = simple_table(
        ["IP address", "Events"],
        [[r["ip"], r["events"]] for r in summary["top_ips"]])
    failed_html = simple_table(
        ["IP address", "Failed logins"],
        [[r["ip"], r["failures"]] for r in summary["top_failed_login_ips"]])
    types_html = simple_table(
        ["Event type", "Count"],
        [[k, v] for k, v in summary["events_by_type"].items()])

    timeline = summary["timeline_by_hour"]
    peak = max((r["events"] for r in timeline), default=0) or 1
    timeline_html = "".join(
        f'<div class="bar-row"><span class="hour">{_esc(r["hour"])}</span>'
        f'<span class="bar-track"><span class="bar-fill" '
        f'style="display:block;width:{round(100 * r["events"] / peak)}%"></span></span>'
        f'<span>{r["events"]}</span></div>'
        for r in timeline) or '<p class="muted">No timestamped events.</p>'

    sources = ", ".join(_esc(s) for s in report.get("sources", [])) or "not recorded"
    return f"""<!DOCTYPE html>
<html lang="en-AU">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{TOOL_NAME} -- Security Report</title>
<style>{_CSS}</style>
</head>
<body>
<header>
  <h1>{TOOL_NAME} -- Security Report</h1>
  <p>Generated {_esc(report["generated_at"])} · Sources: {sources}</p>
  <p>{severity_html}</p>
</header>
<main>
  <div class="cards">{cards_html}</div>
  <section><h2>Findings</h2>{findings_html}</section>
  <section><h2>Top source IPs</h2>{top_ips_html}</section>
  <section><h2>Top IPs by failed logins</h2>{failed_html}</section>
  <section><h2>Events by type</h2>{types_html}</section>
  <section><h2>Timeline (events per hour)</h2>{timeline_html}</section>
</main>
<footer>Generated by {TOOL_NAME}. Findings are indicators for analyst review,
not proof of compromise.</footer>
</body>
</html>
"""


def write_html_report(report: dict[str, Any], path: str | Path) -> Path:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(render_html_report(report), encoding="utf-8")
    return path
