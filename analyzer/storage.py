"""SQLite storage for events, findings and analysis runs.

The CLI and the REST API share this layer, so a finding stored by
``python -m analyzer analyze --db analyser.db`` is immediately visible
through ``GET /findings`` on a server pointed at the same file.

Schema
------
``analysis_runs``
    One row per analysis (CLI invocation or ``POST /analyze``): when it
    ran, where the logs came from, and the headline counts.
``events``
    Every normalised event, with the raw line kept as evidence.
``findings``
    Every detector finding, filterable by severity, rule, IP and user.

Design notes:

* Standard-library ``sqlite3`` only; the database is a single file
  (or ``":memory:"`` for tests and ephemeral API runs).
* All queries are parameterised -- log text is attacker-controlled and
  must never reach SQL string formatting.
* A lock serialises access so one instance is safe to share across
  the WSGI server's threads; file databases use WAL journalling.
* Retention cleanup deletes by *ingestion* time (``created_at``), so
  importing old logs does not instantly expire them.
* Stored log data is sensitive (usernames, IPs, raw lines).  Keep the
  database file out of version control -- ``.gitignore`` already
  excludes ``*.db`` -- and treat backups accordingly.
"""

from __future__ import annotations

import json
import sqlite3
import threading
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any, Optional

from .models import SEVERITIES, Event, Finding

_SCHEMA = """
CREATE TABLE IF NOT EXISTS analysis_runs (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    created_at    TEXT NOT NULL,
    source        TEXT NOT NULL DEFAULT '',
    total_events  INTEGER NOT NULL DEFAULT 0,
    total_findings INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS events (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id        INTEGER REFERENCES analysis_runs(id) ON DELETE CASCADE,
    created_at    TEXT NOT NULL,
    timestamp     TEXT,
    source_format TEXT NOT NULL,
    event_type    TEXT NOT NULL,
    ip            TEXT,
    user          TEXT,
    port          INTEGER,
    destination   TEXT,
    dest_port     INTEGER,
    method        TEXT,
    path          TEXT,
    status        INTEGER,
    user_agent    TEXT,
    success       INTEGER,
    message       TEXT NOT NULL DEFAULT '',
    raw           TEXT NOT NULL DEFAULT '',
    extra_json    TEXT NOT NULL DEFAULT '{}'
);
CREATE TABLE IF NOT EXISTS findings (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id        INTEGER REFERENCES analysis_runs(id) ON DELETE CASCADE,
    created_at    TEXT NOT NULL,
    rule_id       TEXT NOT NULL,
    title         TEXT NOT NULL,
    severity      TEXT NOT NULL,
    score         INTEGER NOT NULL,
    description   TEXT NOT NULL,
    ip            TEXT,
    user          TEXT,
    first_seen    TEXT,
    last_seen     TEXT,
    count         INTEGER NOT NULL DEFAULT 1,
    evidence_json TEXT NOT NULL DEFAULT '[]',
    metadata_json TEXT NOT NULL DEFAULT '{}'
);
CREATE INDEX IF NOT EXISTS idx_events_ip ON events(ip);
CREATE INDEX IF NOT EXISTS idx_events_type ON events(event_type);
CREATE INDEX IF NOT EXISTS idx_events_run ON events(run_id);
CREATE INDEX IF NOT EXISTS idx_findings_severity ON findings(severity);
CREATE INDEX IF NOT EXISTS idx_findings_rule ON findings(rule_id);
CREATE INDEX IF NOT EXISTS idx_findings_ip ON findings(ip);
CREATE INDEX IF NOT EXISTS idx_findings_run ON findings(run_id);
"""


def _iso(value: Optional[datetime]) -> Optional[str]:
    return value.isoformat(timespec="seconds") if value else None


class Storage:
    """Thread-safe SQLite store for runs, events and findings."""

    def __init__(self, path: str | Path = ":memory:"):
        self.path = str(path)
        if self.path != ":memory:":
            parent = Path(self.path).expanduser().parent
            if str(parent):
                parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._conn = sqlite3.connect(self.path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        with self._lock:
            self._conn.execute("PRAGMA foreign_keys = ON")
            if self.path != ":memory:":
                self._conn.execute("PRAGMA journal_mode = WAL")
            self._conn.executescript(_SCHEMA)
            self._conn.commit()

    # -- lifecycle ------------------------------------------------------
    def close(self) -> None:
        with self._lock:
            self._conn.close()

    def __enter__(self) -> "Storage":
        return self

    def __exit__(self, *exc: Any) -> None:
        self.close()

    # -- writes ---------------------------------------------------------
    def create_run(self, source: str = "", total_events: int = 0,
                   total_findings: int = 0,
                   created_at: Optional[datetime] = None) -> int:
        with self._lock:
            cursor = self._conn.execute(
                "INSERT INTO analysis_runs (created_at, source, total_events,"
                " total_findings) VALUES (?, ?, ?, ?)",
                (_iso(created_at or datetime.now()), source,
                 total_events, total_findings))
            self._conn.commit()
            return int(cursor.lastrowid)

    def insert_events(self, events: list[Event], run_id: Optional[int] = None,
                      created_at: Optional[datetime] = None) -> list[int]:
        stamp = _iso(created_at or datetime.now())
        rows = [(
            run_id, stamp, _iso(e.timestamp), e.source_format, e.event_type,
            e.ip, e.user, e.port, e.destination, e.dest_port, e.method,
            e.path, e.status, e.user_agent,
            None if e.success is None else int(e.success),
            e.message, e.raw, json.dumps(e.extra, default=str),
        ) for e in events]
        with self._lock:
            ids = []
            for row in rows:
                cursor = self._conn.execute(
                    "INSERT INTO events (run_id, created_at, timestamp,"
                    " source_format, event_type, ip, user, port, destination,"
                    " dest_port, method, path, status, user_agent, success,"
                    " message, raw, extra_json)"
                    " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?,"
                    " ?, ?, ?)", row)
                ids.append(int(cursor.lastrowid))
            self._conn.commit()
            return ids

    def insert_findings(self, findings: list[Finding],
                        run_id: Optional[int] = None,
                        created_at: Optional[datetime] = None) -> list[int]:
        stamp = _iso(created_at or datetime.now())
        ids = []
        with self._lock:
            for finding in findings:
                cursor = self._conn.execute(
                    "INSERT INTO findings (run_id, created_at, rule_id, title,"
                    " severity, score, description, ip, user, first_seen,"
                    " last_seen, count, evidence_json, metadata_json)"
                    " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    (run_id, stamp, finding.rule_id, finding.title,
                     finding.severity, finding.score, finding.description,
                     finding.ip, finding.user, _iso(finding.first_seen),
                     _iso(finding.last_seen), finding.count,
                     json.dumps(finding.evidence),
                     json.dumps(finding.metadata, default=str)))
                ids.append(int(cursor.lastrowid))
            self._conn.commit()
        return ids

    def store_analysis(self, events: list[Event], findings: list[Finding],
                       source: str = "") -> dict[str, Any]:
        """Store one whole analysis; returns run/finding IDs."""
        run_id = self.create_run(source=source, total_events=len(events),
                                 total_findings=len(findings))
        event_ids = self.insert_events(events, run_id=run_id)
        finding_ids = self.insert_findings(findings, run_id=run_id)
        return {"run_id": run_id, "event_ids": event_ids,
                "finding_ids": finding_ids}

    # -- reads ----------------------------------------------------------
    @staticmethod
    def _finding_dict(row: sqlite3.Row) -> dict[str, Any]:
        return {
            "id": row["id"], "run_id": row["run_id"],
            "created_at": row["created_at"], "rule_id": row["rule_id"],
            "title": row["title"], "severity": row["severity"],
            "score": row["score"], "description": row["description"],
            "ip": row["ip"], "user": row["user"],
            "first_seen": row["first_seen"], "last_seen": row["last_seen"],
            "count": row["count"],
            "evidence": json.loads(row["evidence_json"]),
            "metadata": json.loads(row["metadata_json"]),
        }

    @staticmethod
    def _event_dict(row: sqlite3.Row) -> dict[str, Any]:
        data = dict(row)
        data["extra"] = json.loads(data.pop("extra_json"))
        if data["success"] is not None:
            data["success"] = bool(data["success"])
        return data

    def query_findings(self, severity: Optional[str] = None,
                       rule_id: Optional[str] = None,
                       ip: Optional[str] = None,
                       user: Optional[str] = None,
                       min_score: Optional[int] = None,
                       run_id: Optional[int] = None,
                       limit: int = 100, offset: int = 0) -> list[dict[str, Any]]:
        """Filtered findings, highest score first."""
        if severity is not None and severity not in SEVERITIES:
            raise ValueError(
                f"severity must be one of {', '.join(SEVERITIES)}, "
                f"got {severity!r}")
        clauses, params = [], []
        for column, value in (("severity", severity), ("rule_id", rule_id),
                              ("ip", ip), ("user", user), ("run_id", run_id)):
            if value is not None:
                clauses.append(f"{column} = ?")
                params.append(value)
        if min_score is not None:
            clauses.append("score >= ?")
            params.append(min_score)
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        limit = max(1, min(int(limit), 1000))
        offset = max(0, int(offset))
        with self._lock:
            rows = self._conn.execute(
                f"SELECT * FROM findings {where}"
                " ORDER BY score DESC, id ASC LIMIT ? OFFSET ?",
                (*params, limit, offset)).fetchall()
        return [self._finding_dict(row) for row in rows]

    def count_findings(self, severity: Optional[str] = None,
                       rule_id: Optional[str] = None,
                       ip: Optional[str] = None,
                       user: Optional[str] = None,
                       min_score: Optional[int] = None) -> int:
        clauses, params = [], []
        for column, value in (("severity", severity), ("rule_id", rule_id),
                              ("ip", ip), ("user", user)):
            if value is not None:
                clauses.append(f"{column} = ?")
                params.append(value)
        if min_score is not None:
            clauses.append("score >= ?")
            params.append(min_score)
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        with self._lock:
            row = self._conn.execute(
                f"SELECT COUNT(*) AS n FROM findings {where}", params).fetchone()
        return int(row["n"])

    def get_finding(self, finding_id: int) -> Optional[dict[str, Any]]:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM findings WHERE id = ?", (finding_id,)).fetchone()
        return self._finding_dict(row) if row else None

    def query_events(self, ip: Optional[str] = None,
                     user: Optional[str] = None,
                     event_type: Optional[str] = None,
                     limit: int = 100, offset: int = 0) -> list[dict[str, Any]]:
        clauses, params = [], []
        for column, value in (("ip", ip), ("user", user),
                              ("event_type", event_type)):
            if value is not None:
                clauses.append(f"{column} = ?")
                params.append(value)
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        with self._lock:
            rows = self._conn.execute(
                f"SELECT * FROM events {where} ORDER BY id ASC LIMIT ? OFFSET ?",
                (*params, max(1, min(int(limit), 1000)),
                 max(0, int(offset)))).fetchall()
        return [self._event_dict(row) for row in rows]

    def stats(self) -> dict[str, Any]:
        """Aggregate counts for dashboards and ``GET /stats``."""
        with self._lock:
            def grouped(sql: str) -> dict[str, int]:
                return {str(row[0]): int(row[1]) for row in
                        self._conn.execute(sql).fetchall() if row[0] is not None}

            totals = self._conn.execute(
                "SELECT (SELECT COUNT(*) FROM analysis_runs),"
                " (SELECT COUNT(*) FROM events),"
                " (SELECT COUNT(*) FROM findings)").fetchone()
            severity = grouped(
                "SELECT severity, COUNT(*) FROM findings GROUP BY severity")
            by_rule = grouped(
                "SELECT rule_id, COUNT(*) FROM findings GROUP BY rule_id")
            by_format = grouped(
                "SELECT source_format, COUNT(*) FROM events"
                " GROUP BY source_format")
            by_type = grouped(
                "SELECT event_type, COUNT(*) FROM events GROUP BY event_type")
            top_ips = [{"ip": row[0], "findings": int(row[1])} for row in
                       self._conn.execute(
                           "SELECT ip, COUNT(*) FROM findings WHERE ip IS NOT"
                           " NULL GROUP BY ip ORDER BY COUNT(*) DESC, ip"
                           " LIMIT 10").fetchall()]
            span = self._conn.execute(
                "SELECT MIN(timestamp), MAX(timestamp) FROM events").fetchone()
            worst = self._conn.execute(
                "SELECT MAX(score) FROM findings").fetchone()[0]
        return {
            "total_runs": int(totals[0]),
            "total_events": int(totals[1]),
            "total_findings": int(totals[2]),
            "findings_by_severity": {s: severity.get(s, 0) for s in SEVERITIES},
            "findings_by_rule": dict(sorted(by_rule.items())),
            "events_by_format": dict(sorted(by_format.items())),
            "events_by_type": dict(sorted(by_type.items())),
            "top_finding_ips": top_ips,
            "highest_score": int(worst) if worst is not None else 0,
            "first_event": span[0],
            "last_event": span[1],
        }

    # -- retention --------------------------------------------------------
    def cleanup(self, retention_days: int,
                now: Optional[datetime] = None) -> dict[str, int]:
        """Delete runs/events/findings ingested before the retention cutoff.

        Returns how many rows of each kind were removed.  Deleting a
        run cascades to its events and findings; orphaned rows (stored
        without a run) are deleted by their own ``created_at``.
        """
        if retention_days < 1:
            raise ValueError("retention_days must be a positive integer")
        cutoff = _iso((now or datetime.now()) - timedelta(days=retention_days))
        with self._lock:
            counts = {}
            for table in ("events", "findings"):
                cursor = self._conn.execute(
                    f"DELETE FROM {table} WHERE created_at < ?", (cutoff,))
                counts[table] = cursor.rowcount
            cursor = self._conn.execute(
                "DELETE FROM analysis_runs WHERE created_at < ?", (cutoff,))
            counts["analysis_runs"] = cursor.rowcount
            self._conn.commit()
        return counts
