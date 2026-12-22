"""Normalised data model shared by every parser, detector and report.

The three supported log formats describe the same underlying things --
someone tried to log in, a web request arrived, a network connection was
made -- but spell them very differently.  Parsers translate each line into
an :class:`Event`; detectors and reports only ever see ``Event`` objects,
so adding a fourth format never means touching detection code.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import datetime
from typing import Any, Optional

# Severity levels, lowest to highest.  The numeric score on a Finding is
# the fine-grained version; the level is the bucket used for display.
SEVERITIES = ("low", "medium", "high", "critical")


def severity_for_score(score: int) -> str:
    """Map a 0-100 score onto a severity level."""
    if score >= 85:
        return "critical"
    if score >= 65:
        return "high"
    if score >= 40:
        return "medium"
    return "low"


@dataclass
class Event:
    """One normalised log line.

    Attributes:
        timestamp: When the event happened (naive local time as written in
            the log; ``None`` if the line carried no parseable timestamp).
        source_format: ``"auth"``, ``"apache"`` or ``"windows"``.
        event_type: Normalised category, e.g. ``login_success``,
            ``login_failure``, ``sudo``, ``http_request``,
            ``network_connection``, ``privilege_granted``, ``sudo_failure``,
            ``other``.
        ip: Source IP address, if present.
        user: Account involved, if present.
        port: Source port (SSH client port, etc.), if present.
        destination: Destination host/IP for network events, if present.
        dest_port: Destination port for network events, if present.
        method / path / status / user_agent: HTTP fields (Apache logs).
        success: ``True``/``False`` for authentication outcomes, else None.
        message: Human-readable summary extracted from the line.
        raw: The original line, kept verbatim for evidence.
        extra: Format-specific fields that do not fit the common model
            (Windows EventID, sudo command, logon type, ...).
    """

    timestamp: Optional[datetime]
    source_format: str
    event_type: str
    ip: Optional[str] = None
    user: Optional[str] = None
    port: Optional[int] = None
    destination: Optional[str] = None
    dest_port: Optional[int] = None
    method: Optional[str] = None
    path: Optional[str] = None
    status: Optional[int] = None
    user_agent: Optional[str] = None
    success: Optional[bool] = None
    message: str = ""
    raw: str = ""
    extra: dict[str, Any] = field(default_factory=dict)

    @property
    def is_login_failure(self) -> bool:
        # A failed sudo (event_type="sudo_failure", success=False) is an
        # authentication failure but not a *login* failure, so it must
        # not inflate login-failure counts or the brute-force rule.
        return (
            self.event_type in ("login_failure", "account_locked")
            or (self.success is False and "login" in self.event_type)
        )

    @property
    def is_login_success(self) -> bool:
        return self.event_type == "login_success" or (
            self.success is True and self.event_type.startswith("login")
        )

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["timestamp"] = self.timestamp.isoformat() if self.timestamp else None
        return data


@dataclass
class Finding:
    """One detection result produced by a detector rule."""

    rule_id: str
    title: str
    score: int  # 0-100
    description: str
    ip: Optional[str] = None
    user: Optional[str] = None
    first_seen: Optional[datetime] = None
    last_seen: Optional[datetime] = None
    count: int = 1
    evidence: list[str] = field(default_factory=list)
    metadata: dict[str, Any] = field(default_factory=dict)

    @property
    def severity(self) -> str:
        return severity_for_score(self.score)

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "title": self.title,
            "severity": self.severity,
            "score": self.score,
            "description": self.description,
            "ip": self.ip,
            "user": self.user,
            "first_seen": self.first_seen.isoformat() if self.first_seen else None,
            "last_seen": self.last_seen.isoformat() if self.last_seen else None,
            "count": self.count,
            "evidence": list(self.evidence),
            "metadata": dict(self.metadata),
        }
