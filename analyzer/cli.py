"""Command-line interface.

Subcommands
-----------
analyze          Parse logs, run detectors, print a summary to the terminal.
generate-sample  Write the synthetic sample log files.
report           Parse logs, run detectors, write JSON + HTML reports.

Examples::

    python -m analyzer analyze sample_logs/auth.log sample_logs/access.log
    python -m analyzer generate-sample --output-dir sample_logs --seed 42
    python -m analyzer report sample_logs/*.log --output-dir reports
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path
from typing import Optional, Sequence

from .detectors import DetectorConfig, run_all_detectors
from .models import Finding
from .parsers import parse_files
from .report import build_report, summarise, write_html_report, write_json_report
from .sample_data import write_sample_logs


def _add_detection_options(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--format", choices=["auto", "auth", "apache", "windows"],
                        default="auto",
                        help="log format (default: auto-detect per file)")
    parser.add_argument("--year", type=int, default=None,
                        help="year for syslog timestamps in auth.log, which "
                             "omit it (default: current year)")
    parser.add_argument("--brute-threshold", type=int, default=5,
                        help="failed logins from one IP that trigger the "
                             "brute-force rule (default: 5)")
    parser.add_argument("--brute-window", type=int, default=10,
                        help="brute-force window in minutes (default: 10)")
    parser.add_argument("--scan-threshold", type=int, default=10,
                        help="distinct destination ports that trigger the "
                             "port-scan rule (default: 10)")
    parser.add_argument("--scan-window", type=int, default=10,
                        help="port-scan window in minutes (default: 10)")
    parser.add_argument("--business-start", type=int, default=6,
                        help="business hours start, 0-23 (default: 6)")
    parser.add_argument("--business-end", type=int, default=22,
                        help="business hours end, 0-23 (default: 22)")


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
    return parser


def _config_from(args: argparse.Namespace) -> DetectorConfig:
    return DetectorConfig(
        brute_force_threshold=args.brute_threshold,
        brute_force_window_minutes=args.brute_window,
        port_scan_threshold=args.scan_threshold,
        port_scan_window_minutes=args.scan_window,
        business_start_hour=args.business_start,
        business_end_hour=args.business_end,
    )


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


def _analyse(args: argparse.Namespace):
    missing = [p for p in args.logs if not Path(p).is_file()]
    if missing:
        raise FileNotFoundError(f"log file not found: {', '.join(missing)}")
    events = parse_files(args.logs, fmt=args.format, year=args.year)
    findings = run_all_detectors(events, _config_from(args))
    return events, findings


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

        events, findings = _analyse(args)
        report = build_report(events, findings, sources=list(args.logs))

        if args.command == "analyze":
            print(format_summary(summarise(events, findings), findings,
                                 min_severity=args.min_severity))
            if args.json:
                print(f"\nJSON report written to {write_json_report(report, args.json)}")
            if args.html:
                print(f"HTML report written to {write_html_report(report, args.html)}")
            return 0

        if args.command == "report":
            json_path = args.json or str(Path(args.output_dir) / "report.json")
            html_path = args.html or str(Path(args.output_dir) / "report.html")
            print(f"Analysed {len(events)} events, {len(findings)} findings "
                  f"(overall risk {report['summary']['overall_risk_score']}/100).")
            print(f"JSON report written to {write_json_report(report, json_path)}")
            print(f"HTML report written to {write_html_report(report, html_path)}")
            return 0
    except (FileNotFoundError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
