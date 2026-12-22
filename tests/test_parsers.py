import unittest
from datetime import datetime

from analyzer.parsers import (
    detect_format, parse_apache_line, parse_apache_log, parse_auth_line,
    parse_auth_log, parse_lines, parse_windows_line, parse_windows_log,
)


class TestAuthParser(unittest.TestCase):
    def test_failed_password(self):
        e = parse_auth_line(
            "Dec 22 02:14:01 web01 sshd[2210]: Failed password for admin "
            "from 203.0.113.45 port 44001 ssh2", year=2026)
        self.assertEqual(e.event_type, "login_failure")
        self.assertEqual(e.user, "admin")
        self.assertEqual(e.ip, "203.0.113.45")
        self.assertEqual(e.port, 44001)
        self.assertIs(e.success, False)
        self.assertEqual(e.timestamp, datetime(2026, 12, 22, 2, 14, 1))
        self.assertEqual(e.source_format, "auth")

    def test_failed_password_invalid_user(self):
        e = parse_auth_line(
            "Dec 22 02:14:01 web01 sshd[2210]: Failed password for invalid "
            "user oracle from 203.0.113.45 port 44002 ssh2", year=2026)
        self.assertEqual(e.event_type, "login_failure")
        self.assertEqual(e.user, "oracle")

    def test_accepted_publickey(self):
        e = parse_auth_line(
            "Dec 22 08:45:00 web01 sshd[4100]: Accepted publickey for sarah "
            "from 192.168.1.21 port 51234 ssh2", year=2026)
        self.assertEqual(e.event_type, "login_success")
        self.assertIs(e.success, True)
        self.assertTrue(e.is_login_success)

    def test_iso_timestamp_variant(self):
        e = parse_auth_line(
            "2026-12-22T09:00:00+11:00 web01 sshd[1]: Accepted password for "
            "james from 192.168.1.22 port 50000 ssh2")
        self.assertEqual(e.timestamp, datetime(2026, 12, 22, 9, 0, 0))
        self.assertEqual(e.user, "james")

    def test_sudo_command_fields(self):
        e = parse_auth_line(
            "Dec 22 02:19:02 web01 sudo: admin : TTY=pts/2 ; PWD=/home/admin ; "
            "USER=root ; COMMAND=/bin/cat /etc/shadow", year=2026)
        self.assertEqual(e.event_type, "sudo")
        self.assertEqual(e.user, "admin")
        self.assertEqual(e.extra["target_user"], "root")
        self.assertEqual(e.extra["command"], "/bin/cat /etc/shadow")

    def test_session_opened_and_closed(self):
        opened = parse_auth_line(
            "Dec 22 08:45:03 web01 sshd[4100]: pam_unix(sshd:session): "
            "session opened for user sarah by (uid=0)", year=2026)
        closed = parse_auth_line(
            "Dec 22 17:20:05 web01 sshd[4300]: pam_unix(sshd:session): "
            "session closed for user sarah", year=2026)
        self.assertEqual(opened.event_type, "session_opened")
        self.assertEqual(closed.event_type, "session_closed")
        self.assertEqual(closed.user, "sarah")

    def test_invalid_user_line(self):
        e = parse_auth_line(
            "Dec 22 02:00:00 web01 sshd[9]: Invalid user test from "
            "203.0.113.1 port 40000", year=2026)
        self.assertEqual(e.event_type, "login_failure")
        self.assertTrue(e.extra["invalid_user"])

    def test_authentication_failure_generic(self):
        e = parse_auth_line(
            "Dec 22 02:00:00 web01 sshd[9]: pam_unix(sshd:auth): "
            "authentication failure; logname= uid=0 rhost=203.0.113.9 "
            "user=root", year=2026)
        self.assertEqual(e.event_type, "login_failure")
        self.assertEqual(e.ip, "203.0.113.9")
        self.assertEqual(e.user, "root")

    def test_unrecognised_line_kept_as_other(self):
        e = parse_auth_line(
            "Dec 22 12:00:00 web01 cron[5]: (root) CMD (run-parts /etc/cron.hourly)",
            year=2026)
        self.assertEqual(e.event_type, "other")
        self.assertIn("cron.hourly", e.raw)

    def test_blank_and_comment_lines_skipped(self):
        events = parse_auth_log(["", "# SYNTHETIC SAMPLE DATA", "   "], year=2026)
        self.assertEqual(events, [])
        self.assertIsNone(parse_auth_line("# comment"))


class TestApacheParser(unittest.TestCase):
    LINE = ('203.0.113.45 - - [22/Dec/2026:02:04:10 +1100] '
            '"GET /.env HTTP/1.1" 404 231 "-" "sqlmap/1.8.4"')

    def test_combined_log_fields(self):
        e = parse_apache_line(self.LINE)
        self.assertEqual(e.event_type, "http_request")
        self.assertEqual(e.ip, "203.0.113.45")
        self.assertIsNone(e.user)  # "-" means no authenticated user
        self.assertEqual(e.method, "GET")
        self.assertEqual(e.path, "/.env")
        self.assertEqual(e.status, 404)
        self.assertEqual(e.user_agent, "sqlmap/1.8.4")
        self.assertEqual(e.timestamp, datetime(2026, 12, 22, 2, 4, 10))
        self.assertEqual(e.extra["bytes"], 231)

    def test_authenticated_user_and_query_string(self):
        e = parse_apache_line(
            '192.168.1.21 - sarah [22/Dec/2026:09:12:44 +1100] '
            '"POST /login?next=/dashboard HTTP/1.1" 302 512 "-" "Mozilla/5.0"')
        self.assertEqual(e.user, "sarah")
        self.assertEqual(e.method, "POST")
        self.assertEqual(e.path, "/login?next=/dashboard")
        self.assertEqual(e.status, 302)

    def test_common_log_without_referer_or_agent(self):
        e = parse_apache_line(
            '192.168.1.21 - - [22/Dec/2026:09:12:44 +1100] '
            '"GET / HTTP/1.0" 200 1234')
        self.assertEqual(e.path, "/")
        self.assertIsNone(e.user_agent)

    def test_malformed_line_kept_as_other(self):
        e = parse_apache_line("this is not a log line")
        self.assertEqual(e.event_type, "other")
        self.assertEqual(e.source_format, "apache")

    def test_log_skips_comments(self):
        self.assertEqual(len(parse_apache_log(["# synthetic", self.LINE])), 1)


class TestWindowsParser(unittest.TestCase):
    def test_failed_logon_4625(self):
        e = parse_windows_line(
            "2026-12-22 03:02:05 EventID=4625 "
            "Source=Microsoft-Windows-Security-Auditing Account=administrator "
            "SourceIP=192.0.2.77 LogonType=3 Workstation=UNKNOWN "
            "Message=An account failed to log on")
        self.assertEqual(e.event_type, "login_failure")
        self.assertIs(e.success, False)
        self.assertEqual(e.user, "administrator")
        self.assertEqual(e.ip, "192.0.2.77")
        self.assertEqual(e.extra["event_id"], 4625)
        self.assertEqual(e.extra["logon_type"], 3)
        self.assertEqual(e.message, "An account failed to log on")
        self.assertEqual(e.timestamp, datetime(2026, 12, 22, 3, 2, 5))

    def test_successful_logon_4624(self):
        e = parse_windows_line(
            "2026-12-22 08:50:00 EventID=4624 Account=sarah "
            "SourceIP=192.168.1.21 LogonType=3 Message=An account was "
            "successfully logged on")
        self.assertEqual(e.event_type, "login_success")
        self.assertIs(e.success, True)

    def test_network_connection_5156_has_destination(self):
        e = parse_windows_line(
            "2026-12-22 01:47:00 EventID=5156 SourceIP=203.0.113.99 "
            "DestIP=10.0.0.5 DestPort=3389 Protocol=TCP "
            "Message=The Windows Filtering Platform has permitted a connection")
        self.assertEqual(e.event_type, "network_connection")
        self.assertEqual(e.destination, "10.0.0.5")
        self.assertEqual(e.dest_port, 3389)

    def test_account_created_and_group_added(self):
        created = parse_windows_line(
            "2026-12-22 03:11:20 EventID=4720 Account=svc_backup "
            "SourceIP=192.0.2.77 Message=A user account was created")
        grouped = parse_windows_line(
            "2026-12-22 03:12:03 EventID=4732 Account=svc_backup "
            "Group=Administrators Message=A member was added")
        self.assertEqual(created.event_type, "account_created")
        self.assertEqual(grouped.event_type, "group_membership_added")
        self.assertEqual(grouped.extra["group"], "Administrators")

    def test_unknown_event_id_is_other(self):
        e = parse_windows_line(
            "2026-12-22 10:00:00 EventID=9999 Account=sarah Message=Something")
        self.assertEqual(e.event_type, "other")
        self.assertEqual(e.extra["event_id"], 9999)

    def test_message_with_equals_signs(self):
        e = parse_windows_line(
            "2026-12-22 10:00:00 EventID=4104 Account=sarah "
            "Message=ScriptBlock text: $x = 1; $y = 2")
        self.assertEqual(e.event_type, "powershell_script")
        self.assertIn("$x = 1", e.message)

    def test_log_skips_comments(self):
        lines = ["# SYNTHETIC", "2026-12-22 08:50:00 EventID=4624 Account=sarah"]
        self.assertEqual(len(parse_windows_log(lines)), 1)


class TestFormatDetection(unittest.TestCase):
    def test_detects_each_format(self):
        self.assertEqual(detect_format(
            ["Dec 22 02:14:01 web01 sshd[1]: Failed password for admin "
             "from 203.0.113.1 port 1 ssh2"]), "auth")
        self.assertEqual(detect_format([TestApacheParser.LINE]), "apache")
        self.assertEqual(detect_format(
            ["2026-12-22 03:02:05 EventID=4625 Account=admin"]), "windows")

    def test_detect_format_rejects_garbage(self):
        with self.assertRaises(ValueError):
            detect_format(["hello world", "nothing recognisable here"])

    def test_parse_lines_auto_and_explicit(self):
        auto = parse_lines([TestApacheParser.LINE])
        explicit = parse_lines([TestApacheParser.LINE], fmt="apache")
        self.assertEqual(auto[0].path, explicit[0].path)

    def test_parse_lines_unknown_format(self):
        with self.assertRaises(ValueError):
            parse_lines(["x"], fmt="syslog-ng")


if __name__ == "__main__":
    unittest.main()
