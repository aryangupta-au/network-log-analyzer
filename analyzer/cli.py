"""Command-line interface.

Subcommands
-----------
analyze          Parse logs, run detectors, print a summary to the terminal.
generate-sample  Write the synthetic sample log files.
report           Parse logs, run detectors, write JSON + HTML reports.
serve            Run the REST API (see analyzer/api.py).
findings         Query findings previously stored with --db.

Examples::

    python -m analyzer analyze sample_logs/auth.log sample_logs/access.log
    python -m analyzer analyze sample_logs/*.log --year 2026 \
        --config config.toml --db analyser.db
    python -m analyzer generate-sample --output-dir sample_logs --seed 42
    python -m analyzer report sample_logs/*.log --output-dir reports
    python -m analyzer serve --db analyser.db --port 8000
    python -m analyzer findings --db analyser.db --severity high

Configuration precedence: defaults < --config file (or $ANALYZER_CONFIG)
< environment (ANALYZER_DB/HOST/PORT) < explicit CLI flags.  See
config.example.toml.
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path
from typing import Optional, Sequence

from .config import AppConfig, ConfigError, resolve_config
from .detectors import run_all_detectors
from .models import Finding
from .parsers import parse_files
from .report import build_report, summarise, write_html_report, write_json_report
from .sample_data import write_sample_logs
from .storage import Storage


def _add_detection_options(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--format", choices=["auto", "auth", "apache", "windows"],
                        default="auto",
                        help="log format (default: auto-detect per file)")
    parser.add_argument("--year", type=int, default=None,
                        help="year for syslog timestamps in auth.log, which "
                             "omit it (default: current year)")
    parser.add_argument("--brute-threshold", type=int, default=None,
                        help="failed logins from one IP that trigger the "
                             "brute-force rule (default: 5)")
    parser.add_argument("--brute-window", type=int, default=None,
                        help="brute-force window in minutes (default: 10)")
    parser.add_argument("--scan-threshold", type=int, default=None,
                        help="distinct destination ports that trigger the "
                             "port-scan rule (default: 10)")
    parser.add_argument("--scan-window", type=int, default=None,
                        help="port-scan window in minutes (default: 10)")
    parser.add_argument("--business-start", type=int, default=None,
                        help="business hours start, 0-23 (default: 6)")
    parser.add_argument("--business-end", type=int, default=None,
                        help="business hours end, 0-23 (default: 22)")
    parser.add_argument("--config", metavar="PATH", default=None,
                        help="TOML/JSON config file (thresholds, allowlist, "
                             "severity weights, storage, API); see "
                             "config.example.toml")
    parser.add_argument("--db", metavar="PATH", default=None,
                        help="also store events and findings in this SQLite "
                             "database (default: config storage.database_path "
                             "or $ANALYZER_DB, if set)")
    parser.add_argument("--allow-ip", action="append", default=[],
                        metavar="IP_OR_CIDR",
                        help="suppress findings from this source IP/CIDR; "
                             "repeatable, adds to the config allowlist")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="network-log-analyser",
        description="Security log analysis and threat detection for Linux "
                    "auth.log, Apache combined access logs and Windows-style "
                    "event log text exports.")
    sub = parser.add_subparsers(dest="command", required=True)

    analyze = sub.add_parser("analyze", help="analyse log files and print findings")
    analyze.add_argument("logs", nargs="+", help="log file(s) to analyse")
    _add_detection_options(analyze)
    analyze.add_argument("--json", metavar="PATH",
                         help="also write a JSON report to PATH")
    analyze.add_argument("--html", metavar="PATH",
                         help="also write a standalone HTML report to PATH")
    analyze.add_argument("--min-severity",
                         choices=["low", "medium", "high", "critical"],
                         default="low",
                         help="only print findings at or above this severity")

    generate = sub.add_parser("generate-sample",
                              help="write synthetic sample log files")
    generate.add_argument("--output-dir", default="sample_logs",
                          help="directory to write auth.log, access.log and "
                               "windows.log into (default: sample_logs)")
    generate.add_argument("--seed", type=int, default=42,
                          help="random seed; same seed = same files (default: 42)")

    report = sub.add_parser("report", help="write JSON and HTML reports")
    report.add_argument("logs", nargs="+", help="log file(s) to analyse")
    _add_detection_options(report)
    report.add_argument("--output-dir", default="reports",
                        help="directory for report.json and report.html "
                             "(default: reports)")
    report.add_argument("--json", metavar="PATH", help="JSON report path (overrides --output-dir)")
    report.add_argument("--html", metavar="PATH", help="HTML report path (overrides --output-dir)")

    serve = sub.add_parser("serve", help="run the REST API server")
    serve.add_argument("--host", default=None,
                       help="bind host (default: config / 127.0.0.1)")
    serve.add_argument("--port", type=int, default=None,
                       help="bind port (default: config / 8000)")
    serve.add_argument("--db", metavar="PATH", default=None,
                       help="SQLite database path (default: config / "
                            "$ANALYZER_DB / in-memory)")
    serve.add_argument("--config", metavar="PATH", default=None,
                       help="TOML/JSON config file")

    findings = sub.add_parser(
        "findings", help="query findings stored in a SQLite database")
    findings.add_argument("--db", metavar="PATH", required=True,
                          help="SQLite database written by analyze --db")
    findings.add_argument("--severity",
                          choices=["low", "medium", "high", "critical"],
                          default=None, help="only this severity")
    findings.add_argument("--rule", default=None, help="only this rule ID")
    findings.add_argument("--ip", default=None, help="only this source IP")
    findings.add_argument("--user", default=None, help="only this account")
    findings.add_argument("--min-score", type=int, default=None,
                          help="minimum 0-100 score")
    findings.add_argument("--limit", type=int, default=50,
                          help="maximum rows to print (default: 50)")
    return parser


def _app_config_from(args: argparse.Namespace) -> AppConfig:
    """Config file + environment, then explicit CLI flags on top."""
    config = resolve_config(getattr(args, "config", None))
    detector = config.detector
    overrides = {
        "brute_force_threshold": getattr(args, "brute_threshold", None),
        "brute_force_window_minutes": getattr(args, "brute_window", None),
        "port_scan_threshold": getattr(args, "scan_threshold", None),
        "port_scan_window_minutes": getattr(args, "scan_window", None),
        "business_start_hour": getattr(args, "business_start", None),
        "business_end_hour": getattr(args, "business_end", None),
    }
    for name, value in overrides.items():
        if value is not None:
            setattr(detector, name, value)
    allow = getattr(args, "allow_ip", None) or []
    if allow:
        config.allowlisted_ips = tuple(config.allowlisted_ips) + tuple(allow)
    if getattr(args, "db", None):
        config.database_path = args.db
    return config.validate()


_SEVERITY_RANK = {"low": 0, "medium": 1, "high": 2, "critical": 3}


def format_summary(summary: dict, findings: list[Finding],
                   min_severity: str = "low") -> str:
    """Render the terminal summary printed by ``analyze``."""
    lines = [
        "=" * 72,
        "Network Log Analyser -- summary",
        "=" * 72,
        f"Events analysed : {summary['total_events']}"
        f"  (formats: {summary['events_by_format']})",
        f"Time range      : {summary['first_event']} .. {summary['last_event']}",
        f"Logins          : {summary['login_successes']} succeeded, "
        f"{summary['login_failures']} failed",
        f"Unique IPs      : {summary['unique_ips']}   "
        f"Unique users: {summary['unique_users']}",
        f"Overall risk    : {summary['overall_risk_score']}/100",
        "",
        "Top source IPs:",
    ]
    for row in summary["top_ips"][:5]:
        lines.append(f"  {row['ip']:<18} {row['events']} events")
    if summary["top_failed_login_ips"]:
        lines.append("Top IPs by failed logins:")
        for row in summary["top_failed_login_ips"][:5]:
            lines.append(f"  {row['ip']:<18} {row['failures']} "
                         f"failure{'s' if row['failures'] != 1 else ''}")
    lines.append("")
    lines.append("Timeline (events per hour):")
    peak = max((r["events"] for r in summary["timeline_by_hour"]), default=0) or 1
    for row in summary["timeline_by_hour"]:
        bar = "#" * max(1, round(36 * row["events"] / peak))
        lines.append(f"  {row['hour']}  {bar} {row['events']}")
    lines.append("")
    sev = summary["findings_by_severity"]
    lines.append(
        f"Findings: {summary['total_findings']} "
        f"(critical {sev['critical']}, high {sev['high']}, "
        f"medium {sev['medium']}, low {sev['low']})")
    shown = [f for f in findings
             if _SEVERITY_RANK[f.severity] >= _SEVERITY_RANK[min_severity]]
    for finding in shown:
        lines.append(
            f"  [{finding.severity.upper():>8} {finding.score:>3}/100] "
            f"{finding.title}")
        lines.append(f"             {finding.description}")
    if len(shown) < len(findings):
        lines.append(f"  ({len(findings) - len(shown)} finding(s) below "
                     f"--min-severity {min_severity} not shown)")
    return "\n".join(lines)


def _analyse(args: argparse.Namespace, config: AppConfig):
    missing = [p for p in args.logs if not Path(p).is_file()]
    if missing:
        raise FileNotFoundError(f"log file not found: {', '.join(missing)}")
    events = parse_files(args.logs, fmt=args.format, year=args.year)
    findings = run_all_detectors(events, config)
    return events, findings


def _store_if_configured(config: AppConfig, events, findings,
                         source: str) -> Optional[str]:
    """Persist to SQLite when a database path is configured."""
    if not config.database_path:
        return None
    with Storage(config.database_path) as storage:
        stored = storage.store_analysis(events, findings, source=source)
        removed = {}
        if config.retention_days:
            removed = storage.cleanup(config.retention_days)
    message = (f"Stored run #{stored['run_id']} "
               f"({len(events)} events, {len(findings)} findings) "
               f"in {config.database_path}.")
    if any(removed.values()):
        message += (f" Retention cleanup removed "
                    f"{removed.get('findings', 0)} old finding(s), "
                    f"{removed.get('events', 0)} old event(s).")
    return message


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        if args.command == "generate-sample":
            written = write_sample_logs(args.output_dir, seed=args.seed)
            print("Synthetic sample logs written (fictional data, "
                  "documentation IP ranges):")
            for path in written:
                print(f"  {path}")
            return 0

        if args.command == "serve":
            from .api import serve  # deferred: only needed for the server
            config = _app_config_from(args)
            serve(args.host or config.api_host,
                  args.port or config.api_port, config=config)
            return 0

        if args.command == "findings":
            if not Path(args.db).is_file():
                raise FileNotFoundError(f"database not found: {args.db}")
            with Storage(args.db) as storage:
                rows = storage.query_findings(
                    severity=args.severity, rule_id=args.rule, ip=args.ip,
                    user=args.user, min_score=args.min_score,
                    limit=args.limit)
                total = storage.count_findings(
                    severity=args.severity, rule_id=args.rule, ip=args.ip,
                    user=args.user, min_score=args.min_score)
            print(f"{total} stored finding(s) match; showing {len(rows)}:")
            for row in rows:
                print(f"  #{row['id']} [{row['severity'].upper():>8} "
                      f"{row['score']:>3}/100] {row['title']}")
            return 0

        config = _app_config_from(args)
        events, findings = _analyse(args, config)
        report = build_report(events, findings, sources=list(args.logs))
        stored_message = _store_if_configured(
            config, events, findings, source=", ".join(args.logs))

        if args.command == "analyze":
            print(format_summary(summarise(events, findings), findings,
                                 min_severity=args.min_severity))
            if args.json:
                print(f"\nJSON report written to {write_json_report(report, args.json)}")
            if args.html:
                print(f"HTML report written to {write_html_report(report, args.html)}")
            if stored_message:
                print(stored_message)
            return 0

        if args.command == "report":
            json_path = args.json or str(Path(args.output_dir) / "report.json")
            html_path = args.html or str(Path(args.output_dir) / "report.html")
            print(f"Analysed {len(events)} events, {len(findings)} findings "
                  f"(overall risk {report['summary']['overall_risk_score']}/100).")
            print(f"JSON report written to {write_json_report(report, json_path)}")
            print(f"HTML report written to {write_html_report(report, html_path)}")
            if stored_message:
                print(stored_message)
            return 0
    except (FileNotFoundError, ValueError, ConfigError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
