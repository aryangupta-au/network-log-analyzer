"""Additional detection rules (v2).

These five rules complement the original five in
:mod:`analyzer.detectors`.  They follow the same contract: pure functions
over the normalised :class:`~analyzer.models.Event` list plus a
``DetectorConfig``, returning scored :class:`~analyzer.models.Finding`
objects with raw evidence lines attached.  No I/O, no network calls.

Rules
-----
impossible_travel
    The same account successfully logging in from two distant source
    networks within a short window.  There is deliberately **no GeoIP
    lookup** (the toolkit stays dependency-free and offline), so
    "distance" is approximated from the IP network structure: addresses
    in different /8 networks are treated as far apart, different /16s
    as moderately apart, and different /24s as nearby.  That is a
    heuristic, not geography -- VPNs, NAT pools and mobile carriers can
    all produce false positives, which the finding text states plainly.
dns_tunnelling
    Repeated queries whose subdomains carry very long, high-entropy
    labels -- the shape of data being smuggled out inside DNS names
    (iodine/dnscat-style).  Hostnames are read from structured fields
    (``extra["dns_query"]`` and friends, a hostname ``destination``, or
    the host of an absolute URL in an HTTP path).
rare_user_agent
    A user-agent string seen only once (or very rarely) in an otherwise
    substantial HTTP corpus.  Scanner agents are excluded here because
    ``suspicious_web_request`` already covers them; this rule is about
    *unfamiliar* clients -- a one-off script, a forgotten cron job, or
    someone probing with a hand-rolled tool.
failed_sudo_burst
    Several failed sudo attempts by one account inside a short window:
    someone who is already logged in guessing at the privilege boundary.
account_enumeration
    One source IP failing against many *distinct non-existent* accounts
    (``invalid user`` lines) -- account discovery ahead of a targeted
    password attack, as opposed to guessing one account's password.

Australian spelling is used in user-facing text ("normalised",
"tunnelling"); rule IDs stay snake_case ASCII for machine consumers.
"""

from __future__ import annotations

import ipaddress
import math
import re
from collections import Counter, defaultdict
from datetime import datetime, timedelta
from typing import TYPE_CHECKING, Iterable, Optional
from urllib.parse import urlparse

from .models import Event, Finding

if TYPE_CHECKING:  # pragma: no cover - typing only, avoids a cycle
    from .detectors import DetectorConfig

MAX_EVIDENCE = 5

# RFC 1918 private ranges.  Note that ``ipaddress`` also reports the
# RFC 5737 documentation ranges (192.0.2.0/24, 198.51.100.0/24,
# 203.0.113.0/24) as "private"; those are exactly what the synthetic
# sample data uses to stand in for public addresses, so the private
# check is spelled out explicitly instead of using ``is_private``.
_RFC1918 = tuple(
    ipaddress.ip_network(cidr)
    for cidr in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")
)


def _evidence(events: Iterable[Event]) -> list[str]:
    return [e.raw for e in list(events)[:MAX_EVIDENCE]]


def _span(events: list[Event]) -> tuple[Optional[datetime], Optional[datetime]]:
    times = [e.timestamp for e in events if e.timestamp]
    return (min(times), max(times)) if times else (None, None)


def _densest_window(events: list[Event], window: timedelta) -> list[Event]:
    """Largest subset of events inside ``window`` (two-pointer sweep).

    Mirrors the helper in :mod:`analyzer.detectors`; duplicated here so
    this module stays importable without a circular import.  Events
    without timestamps are treated as one group so timestamp-less logs
    are still analysed.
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


def _parse_ipv4(value: Optional[str]) -> Optional[ipaddress.IPv4Address]:
    if not value:
        return None
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        return None
    return address if isinstance(address, ipaddress.IPv4Address) else None


# --------------------------------------------------------------------------
# Impossible travel (approximate -- no GeoIP)
# --------------------------------------------------------------------------

def _network_distance(first: ipaddress.IPv4Address,
                      second: ipaddress.IPv4Address) -> int:
    """Rough "how far apart" score for two IPv4 addresses.

    3 = different /8, 2 = different /16, 1 = different /24, 0 = same
    /24.  This is a network-topology proxy, not a geographic distance.
    """
    a, b = str(first).split("."), str(second).split(".")
    if a[0] != b[0]:
        return 3
    if a[1] != b[1]:
        return 2
    if a[2] != b[2]:
        return 1
    return 0


def _is_local(address: ipaddress.IPv4Address) -> bool:
    return (address.is_loopback or address.is_link_local
            or address.is_unspecified
            or any(address in network for network in _RFC1918))


def detect_impossible_travel(events: list[Event],
                             config: "DetectorConfig") -> list[Finding]:
    """Same account, distant networks, implausibly short gap.

    A pair triggers when the network distance is at least 2 (different
    /16 or wider) within ``impossible_travel_window_minutes``, or
    distance 1 (different /24) within five minutes.  Logins from
    RFC 1918 / loopback addresses are ignored: an office LAN address
    next to a public one is normal hybrid working, not travel.
    """
    window = timedelta(minutes=config.impossible_travel_window_minutes)
    by_user: dict[str, list[Event]] = defaultdict(list)
    for event in events:
        if not event.is_login_success or not event.user or not event.timestamp:
            continue
        address = _parse_ipv4(event.ip)
        if address is None or _is_local(address):
            continue
        by_user[event.user].append(event)

    findings: list[Finding] = []
    seen_pairs: set[tuple[str, str, str]] = set()
    for user, user_events in sorted(by_user.items()):
        ordered = sorted(user_events, key=lambda e: e.timestamp)
        for earlier, later in zip(ordered, ordered[1:]):
            if earlier.ip == later.ip:
                continue
            gap = later.timestamp - earlier.timestamp
            if gap > window:
                continue
            distance = _network_distance(_parse_ipv4(earlier.ip),
                                         _parse_ipv4(later.ip))
            if distance >= 2 or (distance == 1 and gap <= timedelta(minutes=5)):
                pair = (user, earlier.ip, later.ip)
                if pair in seen_pairs:
                    continue
                seen_pairs.add(pair)
                gap_minutes = max(1, round(gap.total_seconds() / 60))
                score = min(100, 60 + 8 * distance
                            + (10 if gap <= timedelta(minutes=15) else 0))
                findings.append(Finding(
                    rule_id="impossible_travel",
                    title=(f"Possible impossible travel for {user}: "
                           f"{earlier.ip} then {later.ip}"),
                    score=score,
                    description=(
                        f"Account {user} logged in successfully from "
                        f"{earlier.ip} and then from {later.ip} only "
                        f"{gap_minutes} minute(s) later. The addresses sit "
                        f"in distant networks (approximate check based on "
                        f"IP network structure, not GeoIP), so either the "
                        f"account is shared/compromised or a VPN/NAT change "
                        f"explains it -- verify with the user."
                    ),
                    ip=later.ip, user=user,
                    first_seen=earlier.timestamp, last_seen=later.timestamp,
                    count=2,
                    evidence=_evidence([earlier, later]),
                    metadata={
                        "from_ip": earlier.ip, "to_ip": later.ip,
                        "gap_minutes": gap_minutes,
                        "network_distance": distance,
                        "window_minutes": config.impossible_travel_window_minutes,
                        "method": "ip-network-distance approximation (no GeoIP)",
                    },
                ))
    return findings


# --------------------------------------------------------------------------
# DNS tunnelling heuristics
# --------------------------------------------------------------------------

_HOSTNAME_RE = re.compile(
    r"^(?=.{1,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)"
    r"(\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$",
    re.IGNORECASE,
)
_DNS_EXTRA_KEYS = ("dns_query", "query", "query_name", "hostname", "dns_name")


def _candidate_hostnames(event: Event) -> list[str]:
    """Pull plausible hostnames out of an event's structured fields."""
    candidates: list[str] = []
    for key in _DNS_EXTRA_KEYS:
        value = event.extra.get(key)
        if isinstance(value, str) and value:
            candidates.append(value)
    fields = event.extra.get("fields")
    if isinstance(fields, dict):
        for key in ("DNSQuery", "QueryName", "Hostname", "DnsName"):
            value = fields.get(key)
            if isinstance(value, str) and value:
                candidates.append(value)
    if event.destination and _parse_ipv4(event.destination) is None:
        candidates.append(event.destination)
    if event.path and "://" in event.path:
        host = urlparse(event.path).hostname
        if host:
            candidates.append(host)
    normalised = []
    for candidate in candidates:
        host = candidate.strip().rstrip(".").lower()
        if _HOSTNAME_RE.match(host):
            normalised.append(host)
    return normalised


def _shannon_entropy(text: str) -> float:
    """Bits of entropy per character; encoded payloads score high."""
    if not text:
        return 0.0
    counts = Counter(text)
    return -sum((n / len(text)) * math.log2(n / len(text))
                for n in counts.values())


def detect_dns_tunnelling(events: list[Event],
                          config: "DetectorConfig") -> list[Finding]:
    """Long, high-entropy subdomain labels repeated under one parent.

    A query counts as suspicious when its longest label is at least
    ``dns_tunnel_min_label_length`` characters (legitimate service
    names are far shorter; encoded data is not) *and* that label looks
    encoded (Shannon entropy >= 3.5 bits/char, which ordinary words
    rarely reach).  ``dns_tunnel_min_queries`` such queries under the
    same parent domain (last two labels) raise one finding.
    """
    by_parent: dict[str, list[tuple[Event, str, str, float]]] = defaultdict(list)
    for event in events:
        for host in _candidate_hostnames(event):
            labels = host.split(".")
            if len(labels) < 3:
                continue
            longest = max(labels[:-2], key=len) if len(labels) > 2 else labels[0]
            if len(longest) < config.dns_tunnel_min_label_length:
                continue
            entropy = _shannon_entropy(longest)
            if entropy < 3.5:
                continue
            parent = ".".join(labels[-2:])
            by_parent[parent].append((event, host, longest, entropy))

    findings: list[Finding] = []
    for parent, hits in sorted(by_parent.items()):
        if len(hits) < config.dns_tunnel_min_queries:
            continue
        hit_events = [hit[0] for hit in hits]
        first, last = _span(hit_events)
        longest_label = max((len(hit[2]) for hit in hits), default=0)
        max_entropy = max((hit[3] for hit in hits), default=0.0)
        score = min(100, 55 + 4 * (len(hits) - config.dns_tunnel_min_queries)
                    + (10 if longest_label >= 55 else 0)
                    + (10 if max_entropy >= 4.5 else 0))
        source_ips = sorted({e.ip for e in hit_events if e.ip})
        findings.append(Finding(
            rule_id="dns_tunnelling",
            title=f"Possible DNS tunnelling via {parent}",
            score=score,
            description=(
                f"{len(hits)} DNS-style hostname(s) under {parent} carry "
                f"very long, high-entropy subdomain labels (longest "
                f"{longest_label} characters, entropy up to "
                f"{max_entropy:.1f} bits/char). That shape matches data "
                f"being encoded into DNS queries to bypass egress "
                f"controls; legitimate services rarely use labels this "
                f"long. Sample: {hits[0][1]}."
            ),
            ip=source_ips[0] if len(source_ips) == 1 else None,
            first_seen=first, last_seen=last, count=len(hits),
            evidence=_evidence(hit_events),
            metadata={
                "parent_domain": parent,
                "hostnames": sorted({hit[1] for hit in hits})[:20],
                "longest_label_length": longest_label,
                "max_entropy": round(max_entropy, 2),
                "source_ips": source_ips,
            },
        ))
    return findings


# --------------------------------------------------------------------------
# Rare user-agent
# --------------------------------------------------------------------------

# Already reported by suspicious_web_request; rarity would double-count.
_SCANNER_TOKENS = (
    "sqlmap", "nikto", "nmap", "masscan", "hydra", "nessus", "openvas",
    "acunetix", "dirbuster", "gobuster", "wpscan", "zgrab", "nuclei",
    "python-requests", "go-http-client", "libwww-perl",
)
_SCRIPT_TOKENS = ("curl", "wget", "python", "powershell", "httpie", "axios",
                  "okhttp", "java/", "ruby", "perl", "bot", "crawler")


def detect_rare_user_agents(events: list[Event],
                            config: "DetectorConfig") -> list[Finding]:
    """User-agents seen at most ``rare_user_agent_max_count`` times.

    Only fires when the HTTP corpus is at least
    ``rare_user_agent_min_requests`` requests, so a tiny log where
    everything is "rare" stays quiet.  Missing agents and known
    scanners are excluded (covered by ``suspicious_web_request``).
    """
    http_events = [e for e in events if e.event_type == "http_request"]
    if len(http_events) < config.rare_user_agent_min_requests:
        return []
    by_agent: dict[str, list[Event]] = defaultdict(list)
    for event in http_events:
        agent = (event.user_agent or "").strip()
        if not agent or agent == "-":
            continue
        if any(token in agent.lower() for token in _SCANNER_TOKENS):
            continue
        by_agent[agent].append(event)

    findings: list[Finding] = []
    for agent, agent_events in sorted(by_agent.items()):
        if len(agent_events) > config.rare_user_agent_max_count:
            continue
        first, last = _span(agent_events)
        script_like = [t for t in _SCRIPT_TOKENS if t in agent.lower()]
        score = 45 if script_like else 35
        ips = sorted({e.ip for e in agent_events if e.ip})
        findings.append(Finding(
            rule_id="rare_user_agent",
            title=f"Rare user-agent seen {len(agent_events)} time(s): "
                  f"{agent[:60]}",
            score=score,
            description=(
                f"User-agent {agent!r} appears {len(agent_events)} "
                f"time(s) among {len(http_events)} HTTP requests"
                + (f" from {', '.join(ips)}" if ips else "")
                + (". It looks like a scripted client "
                   f"({', '.join(script_like)})." if script_like
                   else ". An unfamiliar one-off client is worth a look: "
                        "a forgotten automation, or someone probing.")
            ),
            ip=ips[0] if len(ips) == 1 else None,
            first_seen=first, last_seen=last, count=len(agent_events),
            evidence=_evidence(agent_events),
            metadata={"user_agent": agent, "source_ips": ips,
                      "total_http_requests": len(http_events),
                      "script_tokens": script_like},
        ))
    return findings


# --------------------------------------------------------------------------
# Failed sudo bursts
# --------------------------------------------------------------------------

def _is_failed_sudo(event: Event) -> bool:
    return (
        event.event_type == "sudo_failure"
        or (event.event_type == "sudo" and event.success is False)
        or bool(event.extra.get("sudo_failed"))
    )


def detect_failed_sudo_bursts(events: list[Event],
                              config: "DetectorConfig") -> list[Finding]:
    """Repeated failed sudo attempts by one account in a short window."""
    by_user: dict[str, list[Event]] = defaultdict(list)
    for event in events:
        if _is_failed_sudo(event):
            by_user[event.user or "unknown"].append(event)

    findings: list[Finding] = []
    window = timedelta(minutes=config.failed_sudo_window_minutes)
    for user, user_events in sorted(by_user.items()):
        burst = _densest_window(user_events, window)
        if len(burst) < config.failed_sudo_threshold:
            continue
        first, last = _span(burst)
        not_in_sudoers = any(
            "not in" in (e.message or "").lower()
            or "not allowed" in (e.message or "").lower()
            for e in burst)
        score = min(100, 60 + 5 * (len(burst) - config.failed_sudo_threshold)
                    + (10 if not_in_sudoers else 0))
        findings.append(Finding(
            rule_id="failed_sudo_burst",
            title=f"Failed sudo burst by {user} ({len(burst)} attempts)",
            score=score,
            description=(
                f"{len(burst)} failed sudo attempts by {user} within "
                f"{config.failed_sudo_window_minutes} minutes"
                + (", including attempts by an account that is not in "
                   "sudoers" if not_in_sudoers else "")
                + ". Someone already logged in is pushing at the "
                  "privilege boundary -- check whether a later sudo "
                  "succeeded."
            ),
            ip=next((e.ip for e in burst if e.ip), None),
            user=None if user == "unknown" else user,
            first_seen=first, last_seen=last, count=len(burst),
            evidence=_evidence(burst),
            metadata={"total_failed_sudo": len(user_events),
                      "window_minutes": config.failed_sudo_window_minutes,
                      "not_in_sudoers": not_in_sudoers},
        ))
    return findings


# --------------------------------------------------------------------------
# Account enumeration
# --------------------------------------------------------------------------

def detect_account_enumeration(events: list[Event],
                               config: "DetectorConfig") -> list[Finding]:
    """Many distinct *non-existent* accounts probed from one IP.

    Distinct-account counting is the point: guessing one password is
    brute force, but cycling through account names that do not exist
    (``invalid user`` in auth.log) is discovery work that precedes a
    targeted attack.
    """
    by_ip: dict[str, list[Event]] = defaultdict(list)
    for event in events:
        if (event.is_login_failure and event.ip and event.user
                and event.extra.get("invalid_user")):
            by_ip[event.ip].append(event)

    findings: list[Finding] = []
    window = timedelta(minutes=config.account_enumeration_window_minutes)
    for ip, ip_events in sorted(by_ip.items()):
        timed = sorted((e for e in ip_events if e.timestamp),
                       key=lambda e: e.timestamp)
        if timed:
            # Densest window measured by *distinct* accounts, not events.
            best: list[Event] = []
            best_distinct = 0
            start = 0
            for end in range(len(timed)):
                while timed[end].timestamp - timed[start].timestamp > window:
                    start += 1
                distinct = len({e.user for e in timed[start:end + 1]})
                if distinct > best_distinct:
                    best_distinct = distinct
                    best = timed[start:end + 1]
            burst = best
        else:
            burst = list(ip_events)
        accounts = sorted({e.user for e in burst if e.user})
        if len(accounts) < config.account_enumeration_threshold:
            continue
        first, last = _span(burst)
        score = min(100, 55 + 4 * (len(accounts)
                                   - config.account_enumeration_threshold))
        findings.append(Finding(
            rule_id="account_enumeration",
            title=f"Account enumeration from {ip} "
                  f"({len(accounts)} non-existent accounts)",
            score=score,
            description=(
                f"{ip} tried {len(accounts)} distinct non-existent "
                f"accounts within "
                f"{config.account_enumeration_window_minutes} minutes "
                f"({', '.join(accounts[:12])}"
                f"{', ...' if len(accounts) > 12 else ''}). Cycling "
                f"through invalid usernames is account discovery, "
                f"usually ahead of a targeted password attack."
            ),
            ip=ip, first_seen=first, last_seen=last, count=len(burst),
            evidence=_evidence(burst),
            metadata={"invalid_accounts": accounts,
                      "distinct_accounts": len(accounts),
                      "window_minutes": config.account_enumeration_window_minutes},
        ))
    return findings


EXTRA_DETECTORS = (
    detect_impossible_travel,
    detect_dns_tunnelling,
    detect_rare_user_agents,
    detect_failed_sudo_bursts,
    detect_account_enumeration,
)

EXTRA_RULE_IDS = (
    "impossible_travel", "dns_tunnelling", "rare_user_agent",
    "failed_sudo_burst", "account_enumeration",
)
