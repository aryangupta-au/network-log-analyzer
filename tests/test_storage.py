import tempfile
import unittest
from datetime import datetime, timedelta
from pathlib import Path

from analyzer.models import Event, Finding
from analyzer.storage import Storage

BASE = datetime(2026, 12, 22, 10, 0, 0)


def event(ip="203.0.113.45", user="admin", event_type="login_failure"):
    return Event(timestamp=BASE, source_format="auth", event_type=event_type,
                 ip=ip, user=user, success=False,
                 message="Failed password", raw=f"failed {user} from {ip}",
                 extra={"invalid_user": True})


def finding(rule_id="brute_force", score=90, ip="203.0.113.45", user="admin"):
    return Finding(rule_id=rule_id, title=f"{rule_id} from {ip}", score=score,
                   description="test finding", ip=ip, user=user,
                   first_seen=BASE, last_seen=BASE, count=6,
                   evidence=["raw line"], metadata={"targeted_users": [user]})


class TestStorage(unittest.TestCase):
    def setUp(self):
        self.storage = Storage(":memory:")

    def tearDown(self):
        self.storage.close()

    def test_store_and_query_round_trip(self):
        stored = self.storage.store_analysis(
            [event(), event(user="root")],
            [finding(), finding(rule_id="port_scan", score=70)],
            source="sample_logs/auth.log (synthetic)")
        self.assertEqual(len(stored["finding_ids"]), 2)
        rows = self.storage.query_findings()
        self.assertEqual(len(rows), 2)
        # Highest score first, evidence/metadata survive the round trip.
        self.assertEqual(rows[0]["rule_id"], "brute_force")
        self.assertEqual(rows[0]["severity"], "critical")
        self.assertEqual(rows[0]["evidence"], ["raw line"])
        self.assertEqual(rows[0]["metadata"]["targeted_users"], ["admin"])
        self.assertEqual(rows[0]["run_id"], stored["run_id"])

    def test_filter_by_severity_rule_ip_and_user(self):
        self.storage.store_analysis([], [
            finding(score=90, ip="203.0.113.45", user="admin"),
            finding(rule_id="off_hours_login", score=45,
                    ip="192.0.2.10", user="sarah"),
            finding(rule_id="port_scan", score=70,
                    ip="203.0.113.99", user=None),
        ])
        self.assertEqual(len(self.storage.query_findings(severity="critical")), 1)
        self.assertEqual(len(self.storage.query_findings(severity="medium")), 1)
        self.assertEqual(
            len(self.storage.query_findings(rule_id="port_scan")), 1)
        self.assertEqual(
            len(self.storage.query_findings(ip="203.0.113.45")), 1)
        self.assertEqual(len(self.storage.query_findings(user="sarah")), 1)
        self.assertEqual(len(self.storage.query_findings(min_score=80)), 1)
        self.assertEqual(self.storage.count_findings(severity="high"), 1)

    def test_invalid_severity_rejected(self):
        with self.assertRaises(ValueError):
            self.storage.query_findings(severity="severe")

    def test_get_finding_and_missing_id(self):
        stored = self.storage.store_analysis([], [finding()])
        row = self.storage.get_finding(stored["finding_ids"][0])
        self.assertEqual(row["title"], "brute_force from 203.0.113.45")
        self.assertIsNone(self.storage.get_finding(999999))

    def test_limit_and_offset(self):
        self.storage.store_analysis(
            [], [finding(score=50 + i) for i in range(5)])
        page = self.storage.query_findings(limit=2, offset=2)
        self.assertEqual([row["score"] for row in page], [52, 51])

    def test_query_events(self):
        self.storage.store_analysis(
            [event(), event(ip="192.0.2.10", user="sarah",
                            event_type="login_success")], [])
        rows = self.storage.query_events(ip="192.0.2.10")
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["user"], "sarah")
        self.assertEqual(rows[0]["extra"], {"invalid_user": True})

    def test_stats(self):
        self.storage.store_analysis(
            [event(), event(user="root")],
            [finding(score=90), finding(rule_id="port_scan", score=70)])
        stats = self.storage.stats()
        self.assertEqual(stats["total_runs"], 1)
        self.assertEqual(stats["total_events"], 2)
        self.assertEqual(stats["total_findings"], 2)
        self.assertEqual(stats["findings_by_severity"]["critical"], 1)
        self.assertEqual(stats["findings_by_rule"]["port_scan"], 1)
        self.assertEqual(stats["events_by_format"]["auth"], 2)
        self.assertEqual(stats["highest_score"], 90)
        self.assertEqual(stats["top_finding_ips"][0]["ip"], "203.0.113.45")

    def test_empty_stats(self):
        stats = self.storage.stats()
        self.assertEqual(stats["total_findings"], 0)
        self.assertEqual(stats["highest_score"], 0)
        self.assertIsNone(stats["first_event"])

    def test_retention_cleanup(self):
        old = BASE - timedelta(days=100)
        self.storage.store_analysis([event()], [finding()])
        # Backdate a second run by inserting with an explicit created_at.
        run_id = self.storage.create_run(source="old", created_at=old)
        self.storage.insert_events([event()], run_id=run_id, created_at=old)
        self.storage.insert_findings([finding()], run_id=run_id, created_at=old)
        removed = self.storage.cleanup(retention_days=90, now=BASE)
        self.assertEqual(removed["findings"], 1)
        self.assertEqual(removed["events"], 1)
        self.assertEqual(removed["analysis_runs"], 1)
        self.assertEqual(self.storage.stats()["total_findings"], 1)

    def test_cleanup_rejects_bad_retention(self):
        with self.assertRaises(ValueError):
            self.storage.cleanup(0)

    def test_file_database_persists_and_creates_parent_dirs(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "nested" / "analyser.db"
            with Storage(path) as storage:
                storage.store_analysis([event()], [finding()],
                                       source="synthetic")
            self.assertTrue(path.is_file())
            with Storage(path) as reopened:
                self.assertEqual(reopened.stats()["total_findings"], 1)

    def test_sql_injection_in_log_text_is_inert(self):
        hostile = finding(ip="203.0.113.45'); DROP TABLE findings; --")
        self.storage.store_analysis([], [hostile])
        rows = self.storage.query_findings(
            ip="203.0.113.45'); DROP TABLE findings; --")
        self.assertEqual(len(rows), 1)
        self.assertEqual(self.storage.stats()["total_findings"], 1)


if __name__ == "__main__":
    unittest.main()
