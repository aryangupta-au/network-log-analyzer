"""Parsers for the three supported log formats.

Formats
-------
auth
    Linux ``/var/log/auth.log`` style (syslog timestamps or ISO-8601),
    covering sshd password success/failure, invalid users, sudo commands
    and session open/close lines.
apache
    Apache/Nginx *combined* access log:
    ``IP - user [day/Mon/year:hh:mm:ss +zzzz] "METHOD path HTTP/x" status
    bytes "referer" "user-agent"``
windows
    Windows-style event log exported as text, one ``key=value`` event per
    line, e.g. ``2026-12-22 02:14:01 EventID=4625 Account=admin
    SourceIP=203.0.113.9 LogonType=3 Message=...``.  This mirrors the
    fields an analyst gets from Event Viewer / ``wevtutil`` exports.
    Network-connection events (EventID 5156) carry ``DestIP``/``DestPort``
    and feed the port-scan detector.

Every parser returns :class:`~analyzer.models.Event` objects and skips
blank lines and ``#`` comments (the bundled sample files use a comment
header to label themselves as synthetic).  Unrecognised lines are kept as
``event_type="other"`` rather than dropped, so nothing is silently lost.
"""

from __future__ import annotations

import re
from datetime import datetime
from pathlib import Path
from typing import Iterable, Optional

from .models import Event

# --------------------------------------------------------------------------
# Shared helpers
# --------------------------------------------------------------------------

_MONTHS = {name: i for i, name in enumerate(
    ["Jan", "Feb", "Mar", "Apr", "May", "Jun",
     "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"], start=1)}

_IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")


def _safe_int(value: Optional[str]) -> Optional[int]:
    try:
        return int(value) if value is not None else None
    except (TypeError, ValueError):
        return None


def _iter_lines(lines: Iterable[str]) -> Iterable[str]:
    for line in lines:
        stripped = line.strip()
        if stripped and not stripped.startswith("#"):
            yield stripped


# --------------------------------------------------------------------------
# Linux auth.log
# --------------------------------------------------------------------------

# Dec 22 02:14:01 hostname sshd[1234]: <message>
_AUTH_SYSLOG_RE = re.compile(
    r"^(?P<mon>[A-Z][a-z]{2})\s+(?P<day>\d{1,2})\s+"
    r"(?P<time>\d{2}:\d{2}:\d{2})\s+(?P<host>\S+)\s+"
    r"(?P<proc>[\w./-]+)(?:\[\d+\])?:\s*(?P<msg>.*)$"
)
# 2026-12-22T02:14:01[.123][+11:00] hostname sshd[1234]: <message>
_AUTH_ISO_RE = re.compile(
    r"^(?P<ts>\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2})(?:\.\d+)?(?:[+-]\d{2}:?\d{2}|Z)?\s+"
    r"(?P<host>\S+)\s+(?P<proc>[\w./-]+)(?:\[\d+\])?:\s*(?P<msg>.*)$"
)

_SSH_FAIL_RE = re.compile(
    r"Failed (?:password|publickey) for (?:invalid user )?(?P<user>\S+) "
    r"from (?P<ip>\S+) port (?P<port>\d+)"
)
_SSH_OK_RE = re.compile(
    r"Accepted (?:password|publickey) for (?P<user>\S+) "
    r"from (?P<ip>\S+) port (?P<port>\d+)"
)
_SSH_INVALID_RE = re.compile(r"Invalid user (?P<user>\S+) from (?P<ip>\S+)(?: port (?P<port>\d+))?")
_SSH_DISCONNECT_RE = re.compile(
    r"(?:Disconnected from|Connection closed by)(?: invalid user)?\s+(?P<user>\S+)?\s*"
    r"(?P<ip>(?:\d{1,3}\.){3}\d{1,3}) port (?P<port>\d+)"
)
# sudo: aryan : TTY=pts/0 ; PWD=/home/aryan ; USER=root ; COMMAND=/bin/cat /etc/shadow
_SUDO_RE = re.compile(
    r"^(?P<user>\S+)\s*:\s*(?P<rest>.*)$"
)
_SUDO_FIELD_RE = re.compile(r"(TTY|PWD|USER|COMMAND)=([^;]*)")
_SESSION_RE = re.compile(r"session (opened|closed) for user (?P<user>\S+)")


def parse_auth_line(line: str, year: Optional[int] = None) -> Optional[Event]:
    """Parse one auth.log line. ``year`` fills in syslog's missing year."""
    line = line.strip()
    if not line or line.startswith("#"):
        return None

    timestamp: Optional[datetime] = None
    host = proc = None
    msg = line

    iso = _AUTH_ISO_RE.match(line)
    syslog = _AUTH_SYSLOG_RE.match(line)
    if iso:
        timestamp = datetime.strptime(iso.group("ts").replace("T", " "), "%Y-%m-%d %H:%M:%S")
        host, proc, msg = iso.group("host"), iso.group("proc"), iso.group("msg")
    elif syslog:
        year = year or datetime.now().year
        hh, mm, ss = (int(p) for p in syslog.group("time").split(":"))
        timestamp = datetime(year, _MONTHS[syslog.group("mon")],
                             int(syslog.group("day")), hh, mm, ss)
        host, proc, msg = syslog.group("host"), syslog.group("proc"), syslog.group("msg")

    extra: dict = {}
    if host:
        extra["host"] = host
    if proc:
        extra["process"] = proc

    def make(event_type: str, **kw) -> Event:
        return Event(timestamp=timestamp, source_format="auth",
                     event_type=event_type, message=msg, raw=line,
                     extra={**extra, **kw.pop("extra", {})}, **kw)

    if proc == "sudo" or msg.startswith("sudo:"):
        body = msg[len("sudo:"):].strip() if msg.startswith("sudo:") else msg
        lowered = body.lower()
        # Failed sudo shapes seen in the wild:
        #   aryan : 3 incorrect password attempts ; TTY=... ; USER=root
        #   aryan : user NOT in sudoers ; TTY=... ; USER=root
        #   pam_unix(sudo:auth): authentication failure; logname=aryan ...
        failed = any(marker in lowered for marker in (
            "incorrect password", "authentication failure",
            "not in sudoers", "not allowed to execute",
            "a password is required"))
        m = _SUDO_RE.match(body)
        fields = {}
        user = None
        if m and not body.startswith("pam_unix"):
            user = m.group("user")
            fields = {k: v.strip()
                      for k, v in _SUDO_FIELD_RE.findall(m.group("rest"))}
        if user is None:
            user_match = re.search(r"\b(?:logname|user)=(\S+)", body)
            user = user_match.group(1) if user_match else None
        extra = {"target_user": fields.get("USER"),
                 "command": fields.get("COMMAND"),
                 "tty": fields.get("TTY"), "pwd": fields.get("PWD")}
        if failed:
            return make("sudo_failure", user=user, success=False,
                        extra={**extra, "sudo_failed": True})
        if m and not body.startswith("pam_unix"):
            return make("sudo", user=user, extra=extra)
        return make("sudo", user=user, extra={"command": body})

    m = _SSH_FAIL_RE.search(msg)
    if m:
        return make("login_failure", ip=m.group("ip"), user=m.group("user"),
                    port=int(m.group("port")), success=False,
                    extra={"invalid_user": "invalid user" in msg})
    m = _SSH_OK_RE.search(msg)
    if m:
        return make("login_success", ip=m.group("ip"), user=m.group("user"),
                    port=int(m.group("port")), success=True)
    m = _SSH_INVALID_RE.search(msg)
    if m:
        return make("login_failure", ip=m.group("ip"), user=m.group("user"),
                    port=_safe_int(m.group("port")), success=False,
                    extra={"invalid_user": True})
    m = _SESSION_RE.search(msg)
    if m:
        opened = m.group(1) == "opened"
        return make("session_opened" if opened else "session_closed",
                    user=m.group("user").rstrip("()"), success=True if opened else None)
    m = _SSH_DISCONNECT_RE.search(msg)
    if m:
        return make("disconnect", ip=m.group("ip"), user=m.group("user"),
                    port=int(m.group("port")))
    if "authentication failure" in msg:
        ip_match = re.search(r"rhost=(\S+)", msg)
        user_match = re.search(r"\buser=(\S+)", msg)
        ip = ip_match.group(1) if ip_match else None
        if ip and not _IP_RE.fullmatch(ip):
            ip = None
        return make("login_failure", ip=ip,
                    user=(user_match.group(1) if user_match else None),
                    success=False)
    if "maximum authentication attempts exceeded" in msg:
        ip_match = _IP_RE.search(msg)
        return make("login_failure", ip=ip_match.group(0) if ip_match else None,
                    success=False, extra={"max_attempts": True})

    ip_match = _IP_RE.search(msg)
    return make("other", ip=ip_match.group(0) if ip_match else None)


def parse_auth_log(lines: Iterable[str], year: Optional[int] = None) -> list[Event]:
    return [e for e in (parse_auth_line(l, year=year) for l in _iter_lines(lines)) if e]


# --------------------------------------------------------------------------
# Apache combined access log
# --------------------------------------------------------------------------

_APACHE_RE = re.compile(
    r'^(?P<ip>\S+) \S+ (?P<user>\S+) '
    r'\[(?P<ts>[^\]]+)\] '
    r'"(?P<method>[A-Z]+) (?P<path>\S+)(?: HTTP/[\d.]+)?" '
    r'(?P<status>\d{3}) (?P<bytes>\S+)'
    r'(?: "(?P<referer>[^"]*)" "(?P<ua>[^"]*)")?'
)


def parse_apache_line(line: str) -> Optional[Event]:
    line = line.strip()
    if not line or line.startswith("#"):
        return None
    m = _APACHE_RE.match(line)
    if not m:
        return Event(timestamp=None, source_format="apache", event_type="other",
                     message=line, raw=line)
    timestamp = None
    try:
        timestamp = datetime.strptime(m.group("ts"), "%d/%b/%Y:%H:%M:%S %z").replace(tzinfo=None)
    except ValueError:
        try:
            timestamp = datetime.strptime(m.group("ts"), "%d/%b/%Y:%H:%M:%S")
        except ValueError:
            timestamp = None
    user = m.group("user")
    return Event(
        timestamp=timestamp, source_format="apache", event_type="http_request",
        ip=m.group("ip"), user=None if user == "-" else user,
        method=m.group("method"), path=m.group("path"),
        status=int(m.group("status")), user_agent=m.group("ua"),
        message=f'{m.group("method")} {m.group("path")} -> {m.group("status")}',
        raw=line,
        extra={"bytes": _safe_int(m.group("bytes")), "referer": m.group("referer")},
    )


def parse_apache_log(lines: Iterable[str]) -> list[Event]:
    return [e for e in (parse_apache_line(l) for l in _iter_lines(lines)) if e]


# --------------------------------------------------------------------------
# Windows-style event log (text export, key=value fields)
# --------------------------------------------------------------------------

# Well-known Security / firewall EventIDs this toolkit understands.
WINDOWS_EVENT_TYPES = {
    4624: "login_success",        # An account was successfully logged on
    4625: "login_failure",        # An account failed to log on
    4634: "session_closed",       # An account was logged off
    4648: "login_success",        # Logon with explicit credentials
    4672: "privilege_granted",    # Special privileges assigned to new logon
    4720: "account_created",      # A user account was created
    4726: "account_deleted",      # A user account was deleted
    4732: "group_membership_added",  # Member added to security-enabled local group
    4740: "account_locked",       # A user account was locked out
    4104: "powershell_script",    # PowerShell script block logging
    5156: "network_connection",   # Windows Filtering Platform permitted a connection
    5157: "network_blocked",      # Windows Filtering Platform blocked a connection
}

_WIN_TS_RE = re.compile(r"^(?P<ts>\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2})\s+(?P<rest>.*)$")
_WIN_KV_RE = re.compile(r"(\w+)=(\"[^\"]*\"|\S+)")


def parse_windows_line(line: str) -> Optional[Event]:
    line = line.strip()
    if not line or line.startswith("#"):
        return None
    timestamp = None
    rest = line
    m = _WIN_TS_RE.match(line)
    if m:
        timestamp = datetime.strptime(m.group("ts").replace("T", " "), "%Y-%m-%d %H:%M:%S")
        rest = m.group("rest")

    fields: dict[str, str] = {}
    # Message= runs to end of line and may contain spaces / '=' signs.
    msg_match = re.search(r"\bMessage=(.*)$", rest)
    message = ""
    if msg_match:
        message = msg_match.group(1).strip().strip('"')
        rest = rest[: msg_match.start()]
    for key, value in _WIN_KV_RE.findall(rest):
        fields[key] = value.strip('"')

    event_id = _safe_int(fields.get("EventID"))
    event_type = WINDOWS_EVENT_TYPES.get(event_id, "other") if event_id else "other"
    success: Optional[bool] = None
    if event_type == "login_success":
        success = True
    elif event_type in ("login_failure", "account_locked"):
        success = False

    ip = fields.get("SourceIP") or fields.get("IpAddress") or fields.get("SourceAddress")
    if ip in ("-", "::1", "127.0.0.1"):
        ip = ip if ip != "-" else None
    return Event(
        timestamp=timestamp, source_format="windows", event_type=event_type,
        ip=ip, user=fields.get("Account") or fields.get("TargetUserName"),
        port=_safe_int(fields.get("SourcePort")),
        destination=fields.get("DestIP") or fields.get("DestinationIP"),
        dest_port=_safe_int(fields.get("DestPort") or fields.get("DestinationPort")),
        success=success, message=message or rest.strip(), raw=line,
        extra={
            "event_id": event_id,
            "source": fields.get("Source"),
            "logon_type": _safe_int(fields.get("LogonType")),
            "workstation": fields.get("Workstation"),
            "group": fields.get("Group"),
            "protocol": fields.get("Protocol"),
            "fields": fields,
        },
    )


def parse_windows_log(lines: Iterable[str]) -> list[Event]:
    return [e for e in (parse_windows_line(l) for l in _iter_lines(lines)) if e]


# --------------------------------------------------------------------------
# Format detection / file loading
# --------------------------------------------------------------------------

PARSERS = {"auth": parse_auth_log, "apache": parse_apache_log, "windows": parse_windows_log}


def detect_format(lines: Iterable[str]) -> str:
    """Guess a file's format from its first recognisable lines."""
    votes = {"auth": 0, "apache": 0, "windows": 0}
    for line in _iter_lines(lines):
        if "EventID=" in line:
            votes["windows"] += 2
        elif _APACHE_RE.match(line):
            votes["apache"] += 2
        elif _AUTH_SYSLOG_RE.match(line) or _AUTH_ISO_RE.match(line):
            votes["auth"] += 2
        elif "sshd" in line or "sudo:" in line:
            votes["auth"] += 1
        if sum(votes.values()) >= 10:
            break
    best = max(votes, key=lambda k: votes[k])
    if votes[best] == 0:
        raise ValueError("could not detect log format (no recognisable lines)")
    return best


def parse_lines(lines: Iterable[str], fmt: str = "auto",
                year: Optional[int] = None) -> list[Event]:
    lines = list(lines)
    if fmt == "auto":
        fmt = detect_format(lines)
    if fmt not in PARSERS:
        raise ValueError(f"unknown format {fmt!r}; expected auto, auth, apache or windows")
    if fmt == "auth":
        return parse_auth_log(lines, year=year)
    return PARSERS[fmt](lines)


def parse_file(path: str | Path, fmt: str = "auto",
               year: Optional[int] = None) -> list[Event]:
    text = Path(path).read_text(encoding="utf-8", errors="replace")
    return parse_lines(text.splitlines(), fmt=fmt, year=year)


def parse_files(paths: Iterable[str | Path], fmt: str = "auto",
                year: Optional[int] = None) -> list[Event]:
    """Parse several files and return all events sorted by timestamp."""
    events: list[Event] = []
    for path in paths:
        events.extend(parse_file(path, fmt=fmt, year=year))
    events.sort(key=lambda e: e.timestamp or datetime.min)
    return events
