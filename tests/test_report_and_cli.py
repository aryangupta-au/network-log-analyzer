import io
import json
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from datetime import datetime, timedelta
from pathlib import Path

from analyzer.cli import format_summary, main
from analyzer.detectors import run_all_detectors
from analyzer.models import Event, Finding
from analyzer.parsers import parse_files
from analyzer.report import (
    build_report, render_html_report, summarise, write_html_report,
    write_json_report,
)
from analyzer.sample_data import (
    generate_apache_log, generate_auth_log, generate_windows_log,
    write_sample_logs,
)

SAMPLE_DIR = Path(__file__).resolve().parent.parent / "sample_logs"


def sample_events():
    return parse_files(
        [SAMPLE_DIR / "auth.log", SAMPLE_DIR / "access.log",
         SAMPLE_DIR / "windows.log"], year=2026)


class TestSummaryStats(unittest.TestCase):
    def test_summary_counts(self):
        events = sample_events()
        findings = run_all_detectors(events)
        summary = summarise(events, findings)
        self.assertEqual(summary["total_events"], len(events))
        self.assertEqual(set(summary["events_by_format"]),
                         {"auth", "apache", "windows"})
        self.assertGreater(summary["login_failures"], summary["login_successes"])
        self.assertEqual(summary["top_failed_login_ips"][0]["ip"], "203.0.113.45")
        self.assertEqual(summary["top_ips"][0]["ip"], "203.0.113.45")
        self.assertTrue(summary["timeline_by_hour"])
        self.assertEqual(len(summary["events_by_hour_of_day"]), 24)
        self.assertEqual(
            sum(summary["findings_by_severity"].values()), len(findings))
        self.assertGreater(summary["overall_risk_score"], 0)

    def test_empty_summary(self):
        summary = summarise([], [])
        self.assertEqual(summary["total_events"], 0)
        self.assertEqual(summary["overall_risk_score"], 0)
        self.assertIsNone(summary["first_event"])

    def test_timeline_buckets_by_hour(self):
        base = datetime(2026, 12, 22, 9, 15)
        events = [Event(timestamp=base + timedelta(minutes=10 * i),
                        source_format="auth", event_type="other", raw="x")
                  for i in range(4)]  # 09:15, 09:25, 09:35, 09:45
        summary = summarise(events, [])
        self.assertEqual(summary["timeline_by_hour"],
                         [{"hour": "2026-12-22 09:00", "events": 4}])


class TestReports(unittest.TestCase):
    def setUp(self):
        self.events = sample_events()
        self.findings = run_all_detectors(self.events)
        self.report = build_report(self.events, self.findings,
                                   sources=["sample_logs/auth.log"])

    def test_json_report_structure(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = write_json_report(self.report, Path(tmp) / "r.json")
            data = json.loads(path.read_text(encoding="utf-8"))
        self.assertEqual(data["tool"], "Network Log Analyser")
        self.assertIn("summary", data)
        self.assertEqual(len(data["findings"]), len(self.findings))
        first = data["findings"][0]
        for key in ("rule_id", "title", "severity", "score", "description",
                    "ip", "count", "evidence"):
            self.assertIn(key, first)

    def test_html_report_is_standalone_and_complete(self):
        html_text = render_html_report(self.report)
        self.assertTrue(html_text.startswith("<!DOCTYPE html>"))
        self.assertIn("Network Log Analyser", html_text)
        self.assertIn("Brute-force", html_text)
        self.assertIn("203.0.113.45", html_text)
        self.assertIn("Timeline", html_text)
        # Standalone: no external assets are loaded (URLs may still appear
        # as escaped evidence text from the logs themselves).
        self.assertNotIn("<script", html_text)
        self.assertNotIn("<link", html_text)
        self.assertNotIn('src="http', html_text)
        self.assertNotIn('href="http', html_text)

    def test_html_report_escapes_attacker_controlled_text(self):
        evil = Finding(
            rule_id="suspicious_web_request",
            title='Probe <script>alert("x")</script>',
            score=80, description="UA was <img src=x onerror=alert(1)>",
            evidence=['GET /<script>alert(1)</script> "evil"'])
        report = build_report([], [evil])
        html_text = render_html_report(report)
        self.assertNotIn("<script>alert", html_text)
        self.assertIn("&lt;script&gt;", html_text)

    def test_html_report_with_no_findings(self):
        html_text = render_html_report(build_report([], []))
        self.assertIn("No findings", html_text)

    def test_write_html_creates_parent_dirs(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = write_html_report(self.report, Path(tmp) / "a" / "b" / "r.html")
            self.assertTrue(path.is_file())


class TestSampleGenerator(unittest.TestCase):
    def test_deterministic_for_seed(self):
        self.assertEqual(generate_auth_log(7), generate_auth_log(7))
        self.assertEqual(generate_apache_log(7), generate_apache_log(7))
        self.assertEqual(generate_windows_log(7), generate_windows_log(7))

    def test_labelled_synthetic(self):
        for text in (generate_auth_log(), generate_apache_log(),
                     generate_windows_log()):
            self.assertIn("SYNTHETIC SAMPLE DATA", text)

    def test_sample_scenario_triggers_every_rule(self):
        findings = run_all_detectors(sample_events())
        rules = {f.rule_id for f in findings}
        self.assertEqual(rules, {
            "brute_force", "port_scan", "privilege_escalation",
            "suspicious_web_request", "off_hours_login",
        })

    def test_write_sample_logs(self):
        with tempfile.TemporaryDirectory() as tmp:
            written = write_sample_logs(tmp, seed=1)
            self.assertEqual([p.name for p in written],
                             ["auth.log", "access.log", "windows.log"])
            for path in written:
                self.assertTrue(path.is_file())
                self.assertGreater(len(path.read_text().splitlines()), 10)


class TestCli(unittest.TestCase):
    def run_cli(self, argv):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = main(argv)
        return code, out.getvalue(), err.getvalue()

    def test_analyze_sample_logs(self):
        code, out, _ = self.run_cli([
            "analyze", str(SAMPLE_DIR / "auth.log"),
            str(SAMPLE_DIR / "access.log"), str(SAMPLE_DIR / "windows.log"),
            "--year", "2026"])
        self.assertEqual(code, 0)
        self.assertIn("Events analysed", out)
        self.assertIn("Brute-force", out)
        self.assertIn("port scan", out.lower())
        self.assertIn("Overall risk", out)

    def test_analyze_min_severity_filter(self):
        code, out, _ = self.run_cli([
            "analyze", str(SAMPLE_DIR / "auth.log"), "--year", "2026",
            "--min-severity", "critical"])
        self.assertEqual(code, 0)
        self.assertIn("not shown", out)

    def test_analyze_writes_json_and_html(self):
        with tempfile.TemporaryDirectory() as tmp:
            json_path = Path(tmp) / "out.json"
            html_path = Path(tmp) / "out.html"
            code, out, _ = self.run_cli([
                "analyze", str(SAMPLE_DIR / "auth.log"), "--year", "2026",
                "--json", str(json_path), "--html", str(html_path)])
            self.assertEqual(code, 0)
            self.assertTrue(json_path.is_file())
            self.assertTrue(html_path.is_file())
            json.loads(json_path.read_text(encoding="utf-8"))

    def test_report_subcommand(self):
        with tempfile.TemporaryDirectory() as tmp:
            code, out, _ = self.run_cli([
                "report", str(SAMPLE_DIR / "windows.log"),
                "--output-dir", tmp])
            self.assertEqual(code, 0)
            self.assertTrue((Path(tmp) / "report.json").is_file())
            self.assertTrue((Path(tmp) / "report.html").is_file())
            self.assertIn("findings", out)

    def test_generate_sample_subcommand(self):
        with tempfile.TemporaryDirectory() as tmp:
            code, out, _ = self.run_cli(
                ["generate-sample", "--output-dir", tmp, "--seed", "3"])
            self.assertEqual(code, 0)
            self.assertIn("Synthetic", out)
            self.assertTrue((Path(tmp) / "auth.log").is_file())

    def test_missing_file_returns_error_code(self):
        code, _, err = self.run_cli(["analyze", "does-not-exist.log"])
        self.assertEqual(code, 2)
        self.assertIn("not found", err)

    def test_format_summary_without_findings(self):
        text = format_summary(summarise([], []), [])
        self.assertIn("Findings: 0", text)


if __name__ == "__main__":
    unittest.main()
