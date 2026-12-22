"""Detection rules over normalised events.

Each detector takes the full event list plus its thresholds and returns
:class:`~analyzer.models.Finding` objects.  Detectors are independent and
pure (no I/O), which keeps them trivial to unit-test: build a handful of
events, run one rule, assert on the findings.

Rules
-----
brute_force
    Many failed logins from one IP (optionally against one account)
    inside a sliding time window.
port_scan
    One source IP touching many distinct destination ports (and/or many
    distinct destinations) inside a sliding window -- the classic
    reconnaissance pattern.  Fed by network-connection events
    (Windows EventID 5156/5157 in the sample data model).
privilege_escalation
    Sudo to root / sensitive sudo commands, Windows special-privilege
    assignment (4672), account creation (4720), group membership changes
    (4732), and -- most importantly -- a *successful* login shortly after
    a burst of failures from the same IP/account, which suggests the
    guessing eventually worked.
suspicious_web_request
    Scanner user-agents (sqlmap, nikto, nmap, ...), missing user-agent,
    and attack patterns in the requested path: directory traversal,
    ``/etc/passwd``, ``.env``, SQL-injection fragments, XSS fragments and
    common admin-panel probing.
off_hours_login
    Successful logins outside configured business hours.

Five further rules live in :mod:`analyzer.detectors_extra` and are run
by :func:`run_all_detectors` as well: impossible travel (approximate,
no GeoIP), DNS tunnelling heuristics, rare user-agents, failed sudo
bursts and account enumeration -- ten rules in total.

Findings from allowlisted source IPs/CIDRs (``allowlisted_ips``) are
suppressed by :func:`run_all_detectors`, and per-rule
``severity_weights`` scale scores before bucketing.  Both default to
no-ops and are normally set from a config file (see
:mod:`analyzer.config`).

Severity scoring: each rule has a base score; volume (how far past the
threshold, how many distinct ports, ...) adds points up to a cap of 100.
Scores bucket into low / medium / high / critical -- see
:func:`analyzer.models.severity_for_score`.
"""

from __future__ import annotations

import ipaddress
import re
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Iterable, Optional
from urllib.parse import unquote

from .models import Event, Finding

MAX_EVIDENCE = 5


@dataclass
class DetectorConfig:
    """Tunable thresholds for every rule (CLI flags map onto these)."""

    brute_force_threshold: int = 5        # failures ...
    brute_force_window_minutes: int = 10  # ... within this window
    port_scan_threshold: int = 10         # distinct destination ports ...
    port_scan_window_minutes: int = 10    # ... within this window
    success_after_failures: int = 3       # failures before a success ...
    success_after_window_minutes: int = 30  # ... within this look-back
    business_start_hour: int = 6          # off-hours = before 06:00 ...
    business_end_hour: int = 22           # ... or at/after 22:00
    # --- v2 rules (analyzer/detectors_extra.py) ---
    impossible_travel_window_minutes: int = 60   # distant logins within...
    dns_tunnel_min_label_length: int = 40        # longest subdomain label
    dns_tunnel_min_queries: int = 3              # ... repeated this often
    rare_user_agent_min_requests: int = 20       # corpus size before rarity
    rare_user_agent_max_count: int = 1           # seen at most this often
    failed_sudo_threshold: int = 3               # failed sudo attempts ...
    failed_sudo_window_minutes: int = 10         # ... within this window
    account_enumeration_threshold: int = 5       # distinct invalid users ...
    account_enumeration_window_minutes: int = 30  # ... within this window
    # --- suppression / scoring policy (config file) ---
    allowlisted_ips: tuple = ()           # IPs or CIDRs never reported
    severity_weights: dict = field(default_factory=dict)  # rule_id -> factor


def _evidence(events: Iterable[Event]) -> list[str]:
    return [e.raw for e in list(events)[:MAX_EVIDENCE]]


def _span(events: list[Event]) -> tuple[Optional[datetime], Optional[datetime]]:
    times = [e.timestamp for e in events if e.timestamp]
    return (min(times), max(times)) if times else (None, None)


def _densest_window(events: list[Event], window: timedelta) -> list[Event]:
    """Return the largest subset of (time-sorted) events inside ``window``.

    Events without timestamps cannot be windowed; they are treated as one
    group so timestamp-less logs still get analysed.
    """
    timed = sorted((e for e in events if e.timestamp), key=lambda e: e.timestamp)
    if not timed:
        return list(events)
    best: list[Event] = []
    start = 0
    for end in range(len(timed)):
        while timed[end].timestamp - timed[start].timestamp > window:
            start += 1
        if end - start + 1 > len(best):
            best = timed[start:end + 1]
    return best


# --------------------------------------------------------------------------
# Brute-force login attempts
# --------------------------------------------------------------------------

def detect_brute_force(events: list[Event], config: DetectorConfig) -> list[Finding]:
    failures = [e for e in events if e.is_login_failure and e.ip]
    by_ip: dict[str, list[Event]] = defaultdict(list)
    for event in failures:
        by_ip[event.ip].append(event)

    findings = []
    window = timedelta(minutes=config.brute_force_window_minutes)
    for ip, ip_events in sorted(by_ip.items()):
        burst = _densest_window(ip_events, window)
        if len(burst) < config.brute_force_threshold:
            continue
        users = sorted({e.user for e in burst if e.user})
        first, last = _span(burst)
        score = min(100, 55 + 4 * (len(burst) - config.brute_force_threshold)
                    + (10 if len(users) >= 4 else 0))  # password spraying
        findings.append(Finding(
            rule_id="brute_force",
            title=f"Brute-force login attempts from {ip}",
            score=score,
            description=(
                f"{len(burst)} failed logins from {ip} within "
                f"{config.brute_force_window_minutes} minutes"
                + (f", targeting accounts: {', '.join(users)}" if users else "")
                + (". Multiple targeted accounts suggests password spraying."
                   if len(users) >= 4 else ".")
            ),
            ip=ip, user=users[0] if len(users) == 1 else None,
            first_seen=first, last_seen=last, count=len(burst),
            evidence=_evidence(burst),
            metadata={"targeted_users": users,
                      "total_failures_from_ip": len(ip_events),
                      "window_minutes": config.brute_force_window_minutes},
        ))
    return findings


# --------------------------------------------------------------------------
# Port-scan pattern
# --------------------------------------------------------------------------

def detect_port_scan(events: list[Event], config: DetectorConfig) -> list[Finding]:
    network = [e for e in events
               if e.event_type in ("network_connection", "network_blocked") and e.ip]
    by_ip: dict[str, list[Event]] = defaultdict(list)
    for event in network:
        by_ip[event.ip].append(event)

    findings = []
    window = timedelta(minutes=config.port_scan_window_minutes)
    for ip, ip_events in sorted(by_ip.items()):
        burst = _densest_window(ip_events, window)
        ports = sorted({e.dest_port for e in burst if e.dest_port is not None})
        destinations = sorted({e.destination for e in burst if e.destination})
        if len(ports) < config.port_scan_threshold:
            continue
        first, last = _span(burst)
        score = min(100, 55 + 3 * (len(ports) - config.port_scan_threshold)
                    + (10 if len(destinations) >= 5 else 0))
        findings.append(Finding(
            rule_id="port_scan",
            title=f"Possible port scan from {ip}",
            score=score,
            description=(
                f"{ip} touched {len(ports)} distinct destination ports"
                + (f" across {len(destinations)} destination"
                 f"{'s' if len(destinations) != 1 else ''}" if destinations else "")
                + f" within {config.port_scan_window_minutes} minutes "
                  f"({len(burst)} connection events). Ports: "
                  f"{', '.join(str(p) for p in ports[:20])}"
                  f"{'...' if len(ports) > 20 else ''}."
            ),
            ip=ip, first_seen=first, last_seen=last, count=len(burst),
            evidence=_evidence(burst),
            metadata={"distinct_ports": ports,
                      "distinct_destinations": destinations,
                      "window_minutes": config.port_scan_window_minutes},
        ))
    return findings


# --------------------------------------------------------------------------
# Privilege escalation
# --------------------------------------------------------------------------

_SENSITIVE_COMMANDS = (
    "/etc/shadow", "/etc/passwd", "visudo", "useradd", "usermod", "passwd",
    "chmod 777", "chown", "iptables", "systemctl stop", "rm -rf",
    "curl", "wget", "nc ", "ncat", "bash -i", "python -c", "perl -e",
)


def detect_privilege_escalation(events: list[Event],
                                config: DetectorConfig) -> list[Finding]:
    findings: list[Finding] = []

    # 1. Sudo usage -- sensitive commands score higher than routine sudo.
    for event in events:
        if event.event_type != "sudo":
            continue
        command = (event.extra.get("command") or "").strip()
        target = event.extra.get("target_user") or "root"
        sensitive = [s for s in _SENSITIVE_COMMANDS if s in command]
        # Routine sudo to root is a medium-severity audit event; a
        # sensitive command (shadow file, user creation, shell escape...)
        # pushes it into high/critical territory.
        score = 30 + (15 if target == "root" else 0) + (30 if sensitive else 0)
        findings.append(Finding(
            rule_id="privilege_escalation",
            title=f"Sudo to {target} by {event.user or 'unknown user'}",
            score=min(100, score),
            description=(
                f"User {event.user} ran '{command or '(command not logged)'}' "
                f"as {target} via sudo."
                + (f" Command matches sensitive pattern(s): {', '.join(sensitive)}."
                   if sensitive else "")
            ),
            ip=event.ip, user=event.user,
            first_seen=event.timestamp, last_seen=event.timestamp,
            count=1, evidence=_evidence([event]),
            metadata={"command": command, "target_user": target,
                      "sensitive_patterns": sensitive},
        ))

    # 2. Windows privilege/account events.
    windows_rules = {
        "privilege_granted": (60, "Special privileges assigned"),
        "account_created": (70, "New user account created"),
        "group_membership_added": (75, "Account added to a security group"),
        "account_locked": (50, "Account locked out"),
    }
    for event in events:
        if event.event_type not in windows_rules:
            continue
        base, label = windows_rules[event.event_type]
        group = event.extra.get("group")
        if group and "admin" in group.lower():
            base += 15
        findings.append(Finding(
            rule_id="privilege_escalation",
            title=f"{label}: {event.user or 'unknown account'}",
            score=min(100, base),
            description=(
                f"Windows EventID {event.extra.get('event_id')} -- {label.lower()}"
                f" for account {event.user}"
                + (f" (group: {group})" if group else "")
                + (f" from {event.ip}" if event.ip else "") + "."
            ),
            ip=event.ip, user=event.user,
            first_seen=event.timestamp, last_seen=event.timestamp,
            count=1, evidence=_evidence([event]),
            metadata={"event_id": event.extra.get("event_id"), "group": group},
        ))

    # 3. Success after a burst of failures -- the guessing may have worked.
    failures = [e for e in events if e.is_login_failure and e.timestamp]
    lookback = timedelta(minutes=config.success_after_window_minutes)
    for event in events:
        if not event.is_login_success or not event.timestamp:
            continue
        prior = [f for f in failures
                 if event.timestamp - lookback <= f.timestamp <= event.timestamp
                 and ((event.ip and f.ip == event.ip)
                      or (event.user and f.user == event.user))]
        if len(prior) < config.success_after_failures:
            continue
        first, _ = _span(prior)
        findings.append(Finding(
            rule_id="privilege_escalation",
            title=f"Successful login after {len(prior)} failures"
                  + (f" from {event.ip}" if event.ip else ""),
            score=min(100, 70 + 3 * (len(prior) - config.success_after_failures)),
            description=(
                f"Account {event.user} logged in successfully"
                + (f" from {event.ip}" if event.ip else "")
                + f" after {len(prior)} failed attempts in the preceding "
                  f"{config.success_after_window_minutes} minutes. Treat this "
                  "account as potentially compromised until verified."
            ),
            ip=event.ip, user=event.user,
            first_seen=first, last_seen=event.timestamp,
            count=len(prior) + 1,
            evidence=_evidence(prior[-4:] + [event]),
            metadata={"prior_failures": len(prior),
                      "window_minutes": config.success_after_window_minutes},
        ))
    return findings


# --------------------------------------------------------------------------
# Suspicious web requests (Apache)
# --------------------------------------------------------------------------

_SCANNER_AGENTS = (
    "sqlmap", "nikto", "nmap", "masscan", "hydra", "nessus", "openvas",
    "acunetix", "dirbuster", "gobuster", "wpscan", "zgrab", "nuclei",
    "python-requests", "go-http-client", "libwww-perl",
)

_PATH_PATTERNS: list[tuple[str, re.Pattern, int]] = [
    ("directory traversal", re.compile(r"(\.\./|\.\.\\|%2e%2e)", re.I), 35),
    ("system file access", re.compile(r"(/etc/passwd|/etc/shadow|boot\.ini|win\.ini)", re.I), 40),
    ("environment/secret file probe", re.compile(r"(\.env\b|\.git/|\.aws/|id_rsa|wp-config)", re.I), 35),
    ("SQL injection fragment", re.compile(
        r"(union\s+select|or\s+1\s*=\s*1|'\s*or\s*'|;\s*drop\s+table|information_schema)", re.I), 40),
    ("XSS fragment", re.compile(r"(<script|%3cscript|onerror\s*=|javascript:)", re.I), 30),
    ("admin panel probing", re.compile(
        r"(/wp-admin|/wp-login|/phpmyadmin|/administrator|/\.well-known/security)", re.I), 15),
    ("shell/upload probe", re.compile(r"(\.php\?|/shell|/cmd\.|eval\(|base64_decode)", re.I), 30),
]


def classify_web_request(event: Event) -> list[tuple[str, int]]:
    """Return [(reason, points), ...] for a suspicious HTTP request."""
    reasons: list[tuple[str, int]] = []
    ua = (event.user_agent or "").strip()
    if not ua or ua == "-":
        reasons.append(("missing user-agent", 10))
    else:
        lowered = ua.lower()
        for scanner in _SCANNER_AGENTS:
            if scanner in lowered:
                reasons.append((f"scanner user-agent ({scanner})", 35))
                break
    decoded_path = unquote(event.path or "")
    for label, pattern, points in _PATH_PATTERNS:
        if pattern.search(decoded_path):
            reasons.append((label, points))
    return reasons


def detect_suspicious_web_requests(events: list[Event],
                                   config: DetectorConfig) -> list[Finding]:
    """Group suspicious requests by source IP into one finding per IP."""
    by_ip: dict[str, list[tuple[Event, list[tuple[str, int]]]]] = defaultdict(list)
    for event in events:
        if event.event_type != "http_request":
            continue
        reasons = classify_web_request(event)
        # A lone missing user-agent is noise; require a real signal or a
        # combination before flagging.
        if reasons and sum(p for _, p in reasons) >= 15:
            by_ip[event.ip or "unknown"].append((event, reasons))

    findings = []
    for ip, hits in sorted(by_ip.items()):
        hit_events = [e for e, _ in hits]
        reason_counts: dict[str, int] = defaultdict(int)
        worst = 0
        for _, reasons in hits:
            worst = max(worst, sum(p for _, p in reasons))
            for label, _ in reasons:
                reason_counts[label] += 1
        first, last = _span(hit_events)
        score = min(100, 35 + min(35, worst) + min(20, 2 * len(hits)))
        summary = ", ".join(f"{label} x{count}"
                            for label, count in sorted(reason_counts.items()))
        findings.append(Finding(
            rule_id="suspicious_web_request",
            title=f"Suspicious web requests from {ip}",
            score=score,
            description=f"{len(hits)} suspicious HTTP request(s) from {ip}: {summary}.",
            ip=None if ip == "unknown" else ip,
            first_seen=first, last_seen=last, count=len(hits),
            evidence=_evidence(hit_events),
            metadata={"reasons": dict(reason_counts),
                      "paths": sorted({e.path for e in hit_events if e.path})[:20],
                      "statuses": sorted({e.status for e in hit_events if e.status})},
        ))
    return findings


# --------------------------------------------------------------------------
# Off-hours logins
# --------------------------------------------------------------------------

def is_off_hours(moment: datetime, config: DetectorConfig) -> bool:
    return moment.hour < config.business_start_hour or moment.hour >= config.business_end_hour


def detect_off_hours_logins(events: list[Event],
                            config: DetectorConfig) -> list[Finding]:
    findings = []
    for event in events:
        if not event.is_login_success or not event.timestamp:
            continue
        if not is_off_hours(event.timestamp, config):
            continue
        # Deep-night logins (00:00-05:00) are more unusual than late evening.
        score = 55 if event.timestamp.hour < 5 else 40
        findings.append(Finding(
            rule_id="off_hours_login",
            title=f"Off-hours login by {event.user or 'unknown user'} "
                  f"at {event.timestamp:%H:%M}",
            score=score,
            description=(
                f"Successful login for {event.user}"
                + (f" from {event.ip}" if event.ip else "")
                + f" at {event.timestamp:%Y-%m-%d %H:%M}, outside business hours "
                  f"({config.business_start_hour:02d}:00-{config.business_end_hour:02d}:00)."
            ),
            ip=event.ip, user=event.user,
            first_seen=event.timestamp, last_seen=event.timestamp,
            count=1, evidence=_evidence([event]),
            metadata={"hour": event.timestamp.hour,
                      "source_format": event.source_format},
        ))
    return findings


# --------------------------------------------------------------------------
# Run everything
# --------------------------------------------------------------------------

DETECTORS = (
    detect_brute_force,
    detect_port_scan,
    detect_privilege_escalation,
    detect_suspicious_web_requests,
    detect_off_hours_logins,
)

ALL_RULE_IDS = (
    "brute_force", "port_scan", "privilege_escalation",
    "suspicious_web_request", "off_hours_login",
    "impossible_travel", "dns_tunnelling", "rare_user_agent",
    "failed_sudo_burst", "account_enumeration",
)


def _is_allowlisted(ip: Optional[str], networks: list) -> bool:
    if not ip or not networks:
        return False
    try:
        address = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return any(address in network for network in networks)


def run_all_detectors(events: list[Event],
                      config=None) -> list[Finding]:
    """Run every rule; findings sorted by score, highest first.

    ``config`` may be a :class:`DetectorConfig`, an
    :class:`analyzer.config.AppConfig` (anything with a
    ``detector_config()`` method), or ``None`` for defaults.  Findings
    whose source IP is allowlisted are suppressed, and per-rule
    severity weights scale the 0-100 score (capped) before sorting.
    """
    if config is not None and hasattr(config, "detector_config"):
        config = config.detector_config()
    config = config or DetectorConfig()

    # Imported here to keep module import order simple: detectors_extra
    # only needs models, and this keeps `import analyzer.detectors`
    # free of any cycle.
    from .detectors_extra import EXTRA_DETECTORS

    findings: list[Finding] = []
    for detector in DETECTORS + EXTRA_DETECTORS:
        findings.extend(detector(events, config))

    networks = []
    for entry in config.allowlisted_ips or ():
        try:
            networks.append(ipaddress.ip_network(entry, strict=False))
        except ValueError:
            continue  # config loading validates; never crash detection
    if networks:
        findings = [f for f in findings if not _is_allowlisted(f.ip, networks)]

    weights = config.severity_weights or {}
    for finding in findings:
        weight = weights.get(finding.rule_id)
        if weight is not None and weight != 1.0:
            finding.score = max(0, min(100, round(finding.score * weight)))
            finding.metadata["severity_weight"] = weight

    findings.sort(key=lambda f: (-f.score, f.first_seen or datetime.min, f.rule_id))
    return findings
