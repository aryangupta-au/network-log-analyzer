import unittest
from datetime import datetime, timedelta

from analyzer.detectors import DetectorConfig, run_all_detectors
from analyzer.detectors_extra import (
    detect_account_enumeration, detect_dns_tunnelling,
    detect_failed_sudo_bursts, detect_impossible_travel,
    detect_rare_user_agents,
)
from analyzer.models import Event
from analyzer.parsers import parse_auth_line

BASE = datetime(2026, 12, 22, 10, 0, 0)
CONFIG = DetectorConfig()


def login(minutes=0, ip="203.0.113.45", user="aryan"):
    return Event(timestamp=BASE + timedelta(minutes=minutes),
                 source_format="auth", event_type="login_success", ip=ip,
                 user=user, success=True, raw=f"accepted {user} from {ip}")


def http(ua="Mozilla/5.0", ip="192.0.2.10", minutes=0, path="/"):
    return Event(timestamp=BASE + timedelta(minutes=minutes),
                 source_format="apache", event_type="http_request", ip=ip,
                 method="GET", path=path, status=200, user_agent=ua,
                 raw=f'GET {path} "{ua}"')


class TestImpossibleTravel(unittest.TestCase):
    def test_distant_networks_quickly_trigger(self):
        events = [login(0, ip="203.0.113.45"), login(20, ip="198.51.100.23")]
        findings = detect_impossible_travel(events, CONFIG)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].rule_id, "impossible_travel")
        self.assertEqual(findings[0].metadata["gap_minutes"], 20)
        self.assertIn("no GeoIP", findings[0].metadata["method"])

    def test_same_network_is_quiet(self):
        events = [login(0, ip="203.0.113.45"), login(10, ip="203.0.113.46")]
        self.assertEqual(detect_impossible_travel(events, CONFIG), [])

    def test_distant_but_slow_is_quiet(self):
        events = [login(0, ip="203.0.113.45"), login(300, ip="198.51.100.23")]
        self.assertEqual(detect_impossible_travel(events, CONFIG), [])

    def test_different_users_are_not_compared(self):
        events = [login(0, ip="203.0.113.45", user="aryan"),
                  login(5, ip="198.51.100.23", user="sarah")]
        self.assertEqual(detect_impossible_travel(events, CONFIG), [])

    def test_lan_address_is_ignored(self):
        # Office LAN then public IP is hybrid working, not travel.
        events = [login(0, ip="192.168.1.21"), login(5, ip="203.0.113.45")]
        self.assertEqual(detect_impossible_travel(events, CONFIG), [])

    def test_window_is_configurable(self):
        config = DetectorConfig(impossible_travel_window_minutes=10)
        events = [login(0, ip="203.0.113.45"), login(20, ip="198.51.100.23")]
        self.assertEqual(detect_impossible_travel(events, config), [])


class TestDnsTunnelling(unittest.TestCase):
    def dns_event(self, host, minutes=0):
        return Event(timestamp=BASE + timedelta(minutes=minutes),
                     source_format="windows", event_type="dns_query",
                     ip="192.0.2.55", destination=host,
                     raw=f"DNS query {host}", extra={"dns_query": host})

    def test_long_entropy_labels_trigger(self):
        labels = ["aGVsbG9Xb3JsZEhlbGxvV29ybGRIZWxsb1dvcmxkSGVsbG8xMjM0",
                  "x9k2m7q4z8w1p5r3t6y0u2i4o6a8s0d2f4g6h8j0k2l4m6n8b0v",
                  "qwertyuiopasdfghjklzxcvbnm1234567890qwertyuiopas"]
        events = [self.dns_event(f"{label}.tunnel.example.com", minutes=i)
                  for i, label in enumerate(labels)]
        findings = detect_dns_tunnelling(events, CONFIG)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].rule_id, "dns_tunnelling")
        self.assertEqual(findings[0].metadata["parent_domain"], "example.com")
        self.assertGreaterEqual(
            findings[0].metadata["longest_label_length"], 40)

    def test_ordinary_hostnames_are_quiet(self):
        events = [self.dns_event(host, minutes=i) for i, host in enumerate(
            ["www.example.com", "mail.example.com", "api.example.com",
             "static-assets.example.com"])]
        self.assertEqual(detect_dns_tunnelling(events, CONFIG), [])

    def test_below_query_threshold_is_quiet(self):
        label = "aGVsbG9Xb3JsZEhlbGxvV29ybGRIZWxsb1dvcmxkSGVsbG8xMjM0"
        events = [self.dns_event(f"{label}.tunnel.example.com")]
        self.assertEqual(detect_dns_tunnelling(events, CONFIG), [])

    def test_long_but_low_entropy_label_is_quiet(self):
        # A long run of one character is not encoded data.
        events = [self.dns_event(f"{'a' * 50}.example.com", minutes=i)
                  for i in range(4)]
        self.assertEqual(detect_dns_tunnelling(events, CONFIG), [])

    def test_absolute_url_host_is_checked(self):
        label = "x9k2m7q4z8w1p5r3t6y0u2i4o6a8s0d2f4g6h8j0k2l4m6n8b0v"
        events = [http(path=f"http://{label}.exfil.example.net/beacon",
                       minutes=i) for i in range(3)]
        findings = detect_dns_tunnelling(events, CONFIG)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].metadata["parent_domain"], "example.net")


class TestRareUserAgent(unittest.TestCase):
    def corpus(self, rare_agent="curl/8.5.0"):
        events = [http(minutes=i) for i in range(24)]
        events.append(http(ua=rare_agent, ip="198.51.100.9", minutes=30))
        return events

    def test_singleton_script_agent_triggers(self):
        findings = detect_rare_user_agents(self.corpus(), CONFIG)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].rule_id, "rare_user_agent")
        self.assertEqual(findings[0].ip, "198.51.100.9")
        self.assertIn("curl", findings[0].metadata["script_tokens"])

    def test_common_agents_are_quiet(self):
        events = [http(minutes=i) for i in range(30)]
        self.assertEqual(detect_rare_user_agents(events, CONFIG), [])

    def test_small_corpus_is_quiet(self):
        events = [http(minutes=i) for i in range(5)]
        events.append(http(ua="curl/8.5.0", minutes=9))
        self.assertEqual(detect_rare_user_agents(events, CONFIG), [])

    def test_scanner_agents_are_not_double_counted(self):
        findings = detect_rare_user_agents(self.corpus("sqlmap/1.8"), CONFIG)
        self.assertEqual(findings, [])


class TestFailedSudoBurst(unittest.TestCase):
    def sudo_failure(self, minutes=0, user="aryan", message="incorrect password"):
        return Event(timestamp=BASE + timedelta(minutes=minutes),
                     source_format="auth", event_type="sudo_failure",
                     user=user, success=False, message=message,
                     raw=f"sudo failure {user}")

    def test_burst_triggers(self):
        events = [self.sudo_failure(minutes=i) for i in range(4)]
        findings = detect_failed_sudo_bursts(events, CONFIG)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].rule_id, "failed_sudo_burst")
        self.assertEqual(findings[0].count, 4)

    def test_below_threshold_is_quiet(self):
        events = [self.sudo_failure(minutes=i) for i in range(2)]
        self.assertEqual(detect_failed_sudo_bursts(events, CONFIG), [])

    def test_not_in_sudoers_scores_higher(self):
        plain = detect_failed_sudo_bursts(
            [self.sudo_failure(minutes=i) for i in range(3)], CONFIG)
        outsider = detect_failed_sudo_bursts(
            [self.sudo_failure(minutes=i, message="user NOT in sudoers")
             for i in range(3)], CONFIG)
        self.assertGreater(outsider[0].score, plain[0].score)

    def test_parser_recognises_failed_sudo_lines(self):
        line = ("Dec 22 02:19:02 web01 sudo: aryan : 3 incorrect password "
                "attempts ; TTY=pts/2 ; PWD=/home/aryan ; USER=root ; "
                "COMMAND=/bin/cat /etc/shadow")
        event = parse_auth_line(line, year=2026)
        self.assertEqual(event.event_type, "sudo_failure")
        self.assertEqual(event.user, "aryan")
        self.assertFalse(event.success)
        # ...and it is not miscounted as a login failure.
        self.assertFalse(event.is_login_failure)

    def test_parser_recognises_pam_sudo_failure(self):
        line = ("Dec 22 02:19:02 web01 sudo: pam_unix(sudo:auth): "
                "authentication failure; logname=aryan uid=1000 euid=0 "
                "tty=/dev/pts/2 ruser=aryan user=aryan")
        event = parse_auth_line(line, year=2026)
        self.assertEqual(event.event_type, "sudo_failure")
        self.assertEqual(event.user, "aryan")


class TestAccountEnumeration(unittest.TestCase):
    def invalid(self, user, minutes=0, ip="203.0.113.45"):
        return Event(timestamp=BASE + timedelta(minutes=minutes),
                     source_format="auth", event_type="login_failure", ip=ip,
                     user=user, success=False, raw=f"invalid user {user}",
                     extra={"invalid_user": True})

    def test_many_distinct_invalid_accounts_trigger(self):
        users = ["admin", "oracle", "postgres", "ftpuser", "test", "deploy"]
        events = [self.invalid(user, minutes=i)
                  for i, user in enumerate(users)]
        findings = detect_account_enumeration(events, CONFIG)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].rule_id, "account_enumeration")
        self.assertEqual(findings[0].metadata["distinct_accounts"], 6)

    def test_same_account_repeatedly_is_brute_force_not_enumeration(self):
        events = [self.invalid("admin", minutes=i) for i in range(10)]
        self.assertEqual(detect_account_enumeration(events, CONFIG), [])

    def test_valid_account_failures_do_not_count(self):
        events = []
        for i, user in enumerate(["a", "b", "c", "d", "e", "f"]):
            event = self.invalid(user, minutes=i)
            event.extra = {"invalid_user": False}
            events.append(event)
        self.assertEqual(detect_account_enumeration(events, CONFIG), [])

    def test_parser_flags_invalid_user_failures(self):
        line = ("Dec 22 02:14:01 web01 sshd[2210]: Failed password for "
                "invalid user oracle from 203.0.113.45 port 44001 ssh2")
        event = parse_auth_line(line, year=2026)
        self.assertTrue(event.extra["invalid_user"])
        line = ("Dec 22 02:14:01 web01 sshd[2210]: Failed password for "
                "aryan from 203.0.113.45 port 44001 ssh2")
        self.assertFalse(parse_auth_line(line, year=2026).extra["invalid_user"])


class TestRunAllIntegration(unittest.TestCase):
    def test_new_rules_run_through_run_all_detectors(self):
        events = [login(0, ip="203.0.113.45"), login(10, ip="198.51.100.23")]
        rules = {f.rule_id for f in run_all_detectors(events, CONFIG)}
        self.assertIn("impossible_travel", rules)

    def test_allowlist_suppresses_findings(self):
        events = [login(0, ip="203.0.113.45"), login(10, ip="198.51.100.23")]
        config = DetectorConfig(allowlisted_ips=("198.51.100.0/24",))
        rules = {f.rule_id for f in run_all_detectors(events, config)}
        self.assertNotIn("impossible_travel", rules)

    def test_severity_weight_scales_score(self):
        events = [login(0, ip="203.0.113.45"), login(10, ip="198.51.100.23")]
        base = run_all_detectors(events, CONFIG)
        weighted = run_all_detectors(
            events, DetectorConfig(severity_weights={"impossible_travel": 0.5}))
        base_score = next(f.score for f in base
                          if f.rule_id == "impossible_travel")
        weighted_finding = next(f for f in weighted
                                if f.rule_id == "impossible_travel")
        self.assertEqual(weighted_finding.score, round(base_score * 0.5))
        self.assertEqual(weighted_finding.metadata["severity_weight"], 0.5)


if __name__ == "__main__":
    unittest.main()
