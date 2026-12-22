import unittest
from datetime import datetime, timedelta

from analyzer.detectors import (
    DetectorConfig, classify_web_request, detect_brute_force,
    detect_off_hours_logins, detect_port_scan,
    detect_privilege_escalation, detect_suspicious_web_requests,
    is_off_hours, run_all_detectors,
)
from analyzer.models import Event, severity_for_score

BASE = datetime(2026, 12, 22, 10, 0, 0)
CONFIG = DetectorConfig()


def failure(minutes=0, ip="203.0.113.45", user="admin", seconds=0):
    return Event(timestamp=BASE + timedelta(minutes=minutes, seconds=seconds),
                 source_format="auth", event_type="login_failure", ip=ip,
                 user=user, success=False, raw=f"failed {user} from {ip}")


def success(minutes=0, ip="203.0.113.45", user="admin", at=None):
    return Event(timestamp=at or BASE + timedelta(minutes=minutes),
                 source_format="auth", event_type="login_success", ip=ip,
                 user=user, success=True, raw=f"accepted {user} from {ip}")


def connection(minutes=0, ip="203.0.113.99", dest="10.0.0.5", port=22, seconds=0):
    return Event(timestamp=BASE + timedelta(minutes=minutes, seconds=seconds),
                 source_format="windows", event_type="network_connection",
                 ip=ip, destination=dest, dest_port=port,
                 raw=f"conn {ip} -> {dest}:{port}")


def http(path="/", ua="Mozilla/5.0", ip="203.0.113.45", status=200, minutes=0):
    return Event(timestamp=BASE + timedelta(minutes=minutes),
                 source_format="apache", event_type="http_request", ip=ip,
                 method="GET", path=path, status=status, user_agent=ua,
                 raw=f'GET {path} "{ua}"')


class TestSeverityScoring(unittest.TestCase):
    def test_score_buckets(self):
        self.assertEqual(severity_for_score(0), "low")
        self.assertEqual(severity_for_score(39), "low")
        self.assertEqual(severity_for_score(40), "medium")
        self.assertEqual(severity_for_score(64), "medium")
        self.assertEqual(severity_for_score(65), "high")
        self.assertEqual(severity_for_score(84), "high")
        self.assertEqual(severity_for_score(85), "critical")
        self.assertEqual(severity_for_score(100), "critical")


class TestBruteForce(unittest.TestCase):
    def test_burst_triggers(self):
        events = [failure(minutes=i) for i in range(6)]
        findings = detect_brute_force(events, CONFIG)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].rule_id, "brute_force")
        self.assertEqual(findings[0].ip, "203.0.113.45")
        self.assertEqual(findings[0].count, 6)
        self.assertTrue(findings[0].evidence)

    def test_below_threshold_is_quiet(self):
        events = [failure(minutes=i) for i in range(4)]
        self.assertEqual(detect_brute_force(events, CONFIG), [])

    def test_spread_out_failures_do_not_trigger(self):
        # 8 failures but never 5 inside any 10-minute window.
        events = [failure(minutes=20 * i) for i in range(8)]
        self.assertEqual(detect_brute_force(events, CONFIG), [])

    def test_separate_ips_counted_separately(self):
        events = ([failure(minutes=i, ip="203.0.113.1") for i in range(5)]
                  + [failure(minutes=i, ip="203.0.113.2") for i in range(3)])
        findings = detect_brute_force(events, CONFIG)
        self.assertEqual([f.ip for f in findings], ["203.0.113.1"])

    def test_password_spraying_noted_and_scored_higher(self):
        single = [failure(minutes=i, user="admin") for i in range(8)]
        spray = [failure(minutes=i, user=u) for i, u in enumerate(
            ["sarah", "james", "emma", "liam", "olivia", "sarah", "james", "emma"])]
        f_single = detect_brute_force(single, CONFIG)[0]
        f_spray = detect_brute_force(spray, CONFIG)[0]
        self.assertGreater(f_spray.score, f_single.score)
        self.assertIn("password spraying", f_spray.description)
        self.assertEqual(len(f_spray.metadata["targeted_users"]), 5)

    def test_custom_threshold(self):
        events = [failure(minutes=i) for i in range(3)]
        config = DetectorConfig(brute_force_threshold=3)
        self.assertEqual(len(detect_brute_force(events, config)), 1)


class TestPortScan(unittest.TestCase):
    def test_many_distinct_ports_triggers(self):
        ports = [21, 22, 23, 25, 53, 80, 110, 135, 139, 443, 445, 993,
                 1723, 3306, 3389, 5900, 8080]
        events = [connection(seconds=10 * i, port=p) for i, p in enumerate(ports)]
        findings = detect_port_scan(events, CONFIG)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].rule_id, "port_scan")
        self.assertEqual(findings[0].metadata["distinct_ports"], sorted(ports))
        self.assertIn(findings[0].severity, ("high", "critical"))

    def test_repeated_same_port_is_not_a_scan(self):
        events = [connection(seconds=5 * i, port=443) for i in range(30)]
        self.assertEqual(detect_port_scan(events, CONFIG), [])

    def test_below_threshold_is_quiet(self):
        events = [connection(seconds=5 * i, port=1000 + i) for i in range(9)]
        self.assertEqual(detect_port_scan(events, CONFIG), [])

    def test_slow_scan_outside_window_is_quiet(self):
        events = [connection(minutes=5 * i, port=1000 + i) for i in range(15)]
        self.assertEqual(detect_port_scan(events, CONFIG), [])

    def test_multiple_destinations_raise_score(self):
        ports = list(range(2000, 2012))
        one_dest = [connection(seconds=5 * i, port=p) for i, p in enumerate(ports)]
        many_dest = [connection(seconds=5 * i, port=p, dest=f"10.0.0.{i}")
                     for i, p in enumerate(ports)]
        self.assertGreater(detect_port_scan(many_dest, CONFIG)[0].score,
                           detect_port_scan(one_dest, CONFIG)[0].score)


class TestPrivilegeEscalation(unittest.TestCase):
    def sudo(self, command, user="admin", target="root"):
        return Event(timestamp=BASE, source_format="auth", event_type="sudo",
                     user=user, raw=f"sudo {command}",
                     extra={"command": command, "target_user": target})

    def test_sensitive_sudo_scores_high(self):
        findings = detect_privilege_escalation(
            [self.sudo("/bin/cat /etc/shadow")], CONFIG)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].severity, "high")
        self.assertIn("/etc/shadow", findings[0].metadata["sensitive_patterns"])

    def test_routine_sudo_scores_medium(self):
        findings = detect_privilege_escalation(
            [self.sudo("/usr/bin/apt update", user="james")], CONFIG)
        self.assertEqual(findings[0].severity, "medium")

    def test_windows_account_created_and_admin_group(self):
        events = [
            Event(timestamp=BASE, source_format="windows",
                  event_type="account_created", user="svc_backup",
                  ip="192.0.2.77", raw="4720", extra={"event_id": 4720}),
            Event(timestamp=BASE, source_format="windows",
                  event_type="group_membership_added", user="svc_backup",
                  ip="192.0.2.77", raw="4732",
                  extra={"event_id": 4732, "group": "Administrators"}),
        ]
        findings = detect_privilege_escalation(events, CONFIG)
        self.assertEqual(len(findings), 2)
        group_finding = max(findings, key=lambda f: f.score)
        self.assertEqual(group_finding.severity, "critical")

    def test_success_after_failures_triggers(self):
        events = [failure(minutes=i) for i in range(5)] + [success(minutes=6)]
        findings = detect_privilege_escalation(events, CONFIG)
        titles = [f.title for f in findings]
        self.assertTrue(any("Successful login after 5 failures" in t for t in titles))
        finding = next(f for f in findings if "after" in f.title)
        self.assertIn(finding.severity, ("high", "critical"))
        self.assertEqual(finding.metadata["prior_failures"], 5)

    def test_success_after_one_typo_is_quiet(self):
        events = [failure(minutes=0), success(minutes=1)]
        self.assertEqual(detect_privilege_escalation(events, CONFIG), [])

    def test_old_failures_outside_lookback_are_quiet(self):
        events = [failure(minutes=i) for i in range(5)] + [success(minutes=120)]
        self.assertEqual(detect_privilege_escalation(events, CONFIG), [])


class TestSuspiciousWebRequests(unittest.TestCase):
    def test_scanner_user_agent(self):
        reasons = classify_web_request(http(ua="sqlmap/1.8.4"))
        self.assertTrue(any("scanner" in r for r, _ in reasons))

    def test_traversal_and_system_file(self):
        labels = [r for r, _ in classify_web_request(http(path="/../../etc/passwd"))]
        self.assertIn("directory traversal", labels)
        self.assertIn("system file access", labels)

    def test_encoded_traversal_decoded(self):
        labels = [r for r, _ in classify_web_request(
            http(path="/%2e%2e/%2e%2e/etc/passwd"))]
        self.assertIn("directory traversal", labels)

    def test_sql_injection_and_env_probe(self):
        labels = [r for r, _ in classify_web_request(
            http(path="/products?id=1 UNION SELECT password FROM users"))]
        self.assertIn("SQL injection fragment", labels)
        labels = [r for r, _ in classify_web_request(http(path="/.env"))]
        self.assertIn("environment/secret file probe", labels)

    def test_normal_request_is_clean(self):
        self.assertEqual(classify_web_request(http(path="/products")), [])
        events = [http(path=p) for p in ("/", "/about", "/products")]
        self.assertEqual(detect_suspicious_web_requests(events, CONFIG), [])

    def test_missing_user_agent_alone_is_noise(self):
        events = [http(path="/", ua="-")]
        self.assertEqual(detect_suspicious_web_requests(events, CONFIG), [])

    def test_grouped_by_ip_with_reasons(self):
        events = [http(path="/.env", ua="sqlmap/1.8", minutes=0),
                  http(path="/wp-admin/", ua="sqlmap/1.8", minutes=1),
                  http(path="/.env", ua="Nikto/2.5", ip="192.0.2.140", minutes=2)]
        findings = detect_suspicious_web_requests(events, CONFIG)
        self.assertEqual(len(findings), 2)
        worst = max(findings, key=lambda f: f.count)
        self.assertEqual(worst.count, 2)
        self.assertIn("scanner user-agent (sqlmap)", worst.metadata["reasons"])


class TestOffHoursLogins(unittest.TestCase):
    def test_deep_night_login_triggers(self):
        events = [success(at=datetime(2026, 12, 22, 2, 17), user="admin")]
        findings = detect_off_hours_logins(events, CONFIG)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].rule_id, "off_hours_login")
        self.assertEqual(findings[0].severity, "medium")

    def test_business_hours_login_is_quiet(self):
        events = [success(at=datetime(2026, 12, 22, 9, 30), user="sarah")]
        self.assertEqual(detect_off_hours_logins(events, CONFIG), [])

    def test_failed_logins_not_flagged(self):
        event = failure()
        event.timestamp = datetime(2026, 12, 22, 2, 0)
        self.assertEqual(detect_off_hours_logins([event], CONFIG), [])

    def test_custom_business_hours(self):
        config = DetectorConfig(business_start_hour=8, business_end_hour=18)
        self.assertTrue(is_off_hours(datetime(2026, 12, 22, 7, 0), config))
        self.assertFalse(is_off_hours(datetime(2026, 12, 22, 9, 0), config))
        self.assertTrue(is_off_hours(datetime(2026, 12, 22, 18, 0), config))


class TestRunAll(unittest.TestCase):
    def test_findings_sorted_by_score_descending(self):
        events = ([failure(minutes=i) for i in range(10)]
                  + [success(at=datetime(2026, 12, 22, 2, 0), user="emma",
                             ip="192.168.1.23")])
        findings = run_all_detectors(events, CONFIG)
        scores = [f.score for f in findings]
        self.assertEqual(scores, sorted(scores, reverse=True))
        self.assertGreaterEqual(len(findings), 2)

    def test_empty_input(self):
        self.assertEqual(run_all_detectors([], CONFIG), [])


if __name__ == "__main__":
    unittest.main()
