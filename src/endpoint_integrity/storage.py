"""SQLite persistence layer: schema, connections and parameterized queries.

Every query in this module uses ``?`` placeholders — no query in this codebase
builds SQL by string interpolation of caller-supplied values.
"""

from __future__ import annotations

import json
import sqlite3
from collections.abc import Iterable
from pathlib import Path

from endpoint_integrity.models import (
    Alert,
    AlertLevel,
    ChangeType,
    FileChange,
    FileRecord,
    ScanSummary,
    WindowsEvent,
)

SCHEMA = """
PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS monitored_roots (
    id INTEGER PRIMARY KEY,
    display_name TEXT NOT NULL,
    root_path TEXT NOT NULL UNIQUE,
    created_at_utc TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS baselines (
    id INTEGER PRIMARY KEY,
    monitored_root_id INTEGER NOT NULL REFERENCES monitored_roots(id),
    created_at_utc TEXT NOT NULL,
    exclusions_json TEXT NOT NULL DEFAULT '[]',
    derived_from_scan_id INTEGER REFERENCES scans(id)
);

CREATE TABLE IF NOT EXISTS baseline_files (
    id INTEGER PRIMARY KEY,
    baseline_id INTEGER NOT NULL REFERENCES baselines(id) ON DELETE CASCADE,
    relative_path TEXT NOT NULL,
    size INTEGER NOT NULL,
    mtime_utc TEXT NOT NULL,
    sha256 TEXT NOT NULL,
    UNIQUE(baseline_id, relative_path)
);
CREATE INDEX IF NOT EXISTS idx_baseline_files_baseline ON baseline_files(baseline_id);

CREATE TABLE IF NOT EXISTS scans (
    id INTEGER PRIMARY KEY,
    baseline_id INTEGER NOT NULL REFERENCES baselines(id),
    started_at_utc TEXT NOT NULL,
    finished_at_utc TEXT,
    accepted_at_utc TEXT
);

CREATE TABLE IF NOT EXISTS changes (
    id INTEGER PRIMARY KEY,
    scan_id INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    relative_path TEXT NOT NULL,
    change_type TEXT NOT NULL,
    old_sha256 TEXT,
    new_sha256 TEXT,
    detail TEXT,
    detected_at_utc TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_changes_scan ON changes(scan_id);

CREATE TABLE IF NOT EXISTS windows_events (
    id INTEGER PRIMARY KEY,
    log_name TEXT NOT NULL,
    event_id INTEGER NOT NULL,
    time_created_utc TEXT NOT NULL,
    provider TEXT NOT NULL,
    level TEXT NOT NULL,
    summary TEXT NOT NULL,
    collected_at_utc TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_events_time ON windows_events(time_created_utc);

CREATE TABLE IF NOT EXISTS alerts (
    id INTEGER PRIMARY KEY,
    scan_id INTEGER REFERENCES scans(id) ON DELETE CASCADE,
    rule_name TEXT NOT NULL,
    level TEXT NOT NULL,
    reason TEXT NOT NULL,
    time_window_start_utc TEXT NOT NULL,
    time_window_end_utc TEXT NOT NULL,
    related_change_paths_json TEXT NOT NULL DEFAULT '[]',
    related_event_ids_json TEXT NOT NULL DEFAULT '[]',
    limitations TEXT,
    created_at_utc TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_alerts_scan ON alerts(scan_id);

CREATE TABLE IF NOT EXISTS audit_events (
    id INTEGER PRIMARY KEY,
    event_type TEXT NOT NULL,
    detail TEXT NOT NULL,
    created_at_utc TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS reports (
    id INTEGER PRIMARY KEY,
    scan_id INTEGER NOT NULL REFERENCES scans(id),
    format TEXT NOT NULL,
    created_at_utc TEXT NOT NULL,
    path TEXT NOT NULL
);
"""


def connect(db_path: Path) -> sqlite3.Connection:
    conn = sqlite3.connect(db_path)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON;")
    return conn


def init_db(conn: sqlite3.Connection) -> None:
    with conn:
        conn.executescript(SCHEMA)


# --- monitored roots ---------------------------------------------------


def get_or_create_monitored_root(conn: sqlite3.Connection, *, display_name: str, root_path: str, now_utc: str) -> int:
    with conn:
        conn.execute(
            "INSERT OR IGNORE INTO monitored_roots (display_name, root_path, created_at_utc) VALUES (?, ?, ?)",
            (display_name, root_path, now_utc),
        )
        row = conn.execute(
            "SELECT id FROM monitored_roots WHERE root_path = ?", (root_path,)
        ).fetchone()
    return int(row["id"])


# --- baselines -----------------------------------------------------------


def insert_baseline(
    conn: sqlite3.Connection,
    *,
    monitored_root_id: int,
    now_utc: str,
    exclusions: list[str],
    files: Iterable[FileRecord],
    derived_from_scan_id: int | None = None,
) -> int:
    with conn:
        cur = conn.execute(
            "INSERT INTO baselines (monitored_root_id, created_at_utc, exclusions_json, derived_from_scan_id) "
            "VALUES (?, ?, ?, ?)",
            (monitored_root_id, now_utc, json.dumps(exclusions), derived_from_scan_id),
        )
        baseline_id = int(cur.lastrowid)
        conn.executemany(
            "INSERT INTO baseline_files (baseline_id, relative_path, size, mtime_utc, sha256) "
            "VALUES (?, ?, ?, ?, ?)",
            (
                (baseline_id, f.relative_path, f.size, f.mtime_utc, f.sha256)
                for f in files
            ),
        )
    return baseline_id


def get_latest_baseline_id(conn: sqlite3.Connection, monitored_root_id: int) -> int | None:
    row = conn.execute(
        "SELECT id FROM baselines WHERE monitored_root_id = ? ORDER BY id DESC LIMIT 1",
        (monitored_root_id,),
    ).fetchone()
    return int(row["id"]) if row else None


def get_baseline_files(conn: sqlite3.Connection, baseline_id: int) -> dict[str, FileRecord]:
    rows = conn.execute(
        "SELECT relative_path, size, mtime_utc, sha256 FROM baseline_files WHERE baseline_id = ?",
        (baseline_id,),
    ).fetchall()
    return {
        row["relative_path"]: FileRecord(
            relative_path=row["relative_path"],
            size=row["size"],
            mtime_utc=row["mtime_utc"],
            sha256=row["sha256"],
        )
        for row in rows
    }


def list_baselines(conn: sqlite3.Connection) -> list[sqlite3.Row]:
    return conn.execute(
        "SELECT b.id AS id, mr.display_name AS display_name, b.created_at_utc AS created_at_utc, "
        "(SELECT COUNT(*) FROM baseline_files bf WHERE bf.baseline_id = b.id) AS file_count "
        "FROM baselines b JOIN monitored_roots mr ON mr.id = b.monitored_root_id ORDER BY b.id"
    ).fetchall()


def get_baseline_root(conn: sqlite3.Connection, baseline_id: int) -> sqlite3.Row | None:
    return conn.execute(
        "SELECT mr.id, mr.display_name, mr.root_path, b.exclusions_json "
        "FROM baselines b JOIN monitored_roots mr ON mr.id = b.monitored_root_id "
        "WHERE b.id = ?",
        (baseline_id,),
    ).fetchone()


# --- scans -----------------------------------------------------------------


def insert_scan(conn: sqlite3.Connection, *, baseline_id: int, started_at_utc: str) -> int:
    with conn:
        cur = conn.execute(
            "INSERT INTO scans (baseline_id, started_at_utc) VALUES (?, ?)",
            (baseline_id, started_at_utc),
        )
    return int(cur.lastrowid)


def finish_scan(conn: sqlite3.Connection, scan_id: int, *, finished_at_utc: str) -> None:
    with conn:
        conn.execute(
            "UPDATE scans SET finished_at_utc = ? WHERE id = ?", (finished_at_utc, scan_id)
        )


def mark_scan_accepted(conn: sqlite3.Connection, scan_id: int, *, accepted_at_utc: str) -> None:
    with conn:
        conn.execute(
            "UPDATE scans SET accepted_at_utc = ? WHERE id = ?", (accepted_at_utc, scan_id)
        )


def get_scan(conn: sqlite3.Connection, scan_id: int) -> sqlite3.Row | None:
    return conn.execute("SELECT * FROM scans WHERE id = ?", (scan_id,)).fetchone()


def insert_changes(conn: sqlite3.Connection, scan_id: int, changes: Iterable[FileChange]) -> None:
    with conn:
        conn.executemany(
            "INSERT INTO changes "
            "(scan_id, relative_path, change_type, old_sha256, new_sha256, detail, detected_at_utc) "
            "VALUES (?, ?, ?, ?, ?, ?, ?)",
            (
                (
                    scan_id,
                    c.relative_path,
                    c.change_type.value,
                    c.old_sha256,
                    c.new_sha256,
                    c.detail,
                    c.detected_at_utc,
                )
                for c in changes
            ),
        )


def get_changes_for_scan(conn: sqlite3.Connection, scan_id: int) -> list[FileChange]:
    rows = conn.execute(
        "SELECT relative_path, change_type, old_sha256, new_sha256, detail, detected_at_utc "
        "FROM changes WHERE scan_id = ? ORDER BY relative_path",
        (scan_id,),
    ).fetchall()
    return [
        FileChange(
            relative_path=row["relative_path"],
            change_type=ChangeType(row["change_type"]),
            old_sha256=row["old_sha256"],
            new_sha256=row["new_sha256"],
            detected_at_utc=row["detected_at_utc"],
            detail=row["detail"],
        )
        for row in rows
    ]


def get_scan_summary(conn: sqlite3.Connection, scan_id: int) -> ScanSummary | None:
    scan = get_scan(conn, scan_id)
    if scan is None:
        return None
    root = get_baseline_root(conn, scan["baseline_id"])
    counts = {"added": 0, "modified": 0, "deleted": 0, "inaccessible": 0}
    for row in conn.execute(
        "SELECT change_type, COUNT(*) AS n FROM changes WHERE scan_id = ? GROUP BY change_type",
        (scan_id,),
    ):
        counts[row["change_type"]] = row["n"]
    return ScanSummary(
        scan_id=scan_id,
        baseline_id=scan["baseline_id"],
        monitored_root_display_name=root["display_name"] if root else "desconhecido",
        started_at_utc=scan["started_at_utc"],
        finished_at_utc=scan["finished_at_utc"],
        added=counts["added"],
        modified=counts["modified"],
        deleted=counts["deleted"],
        inaccessible=counts["inaccessible"],
        accepted_at_utc=scan["accepted_at_utc"],
    )


# --- windows events ----------------------------------------------------


def insert_windows_events(conn: sqlite3.Connection, events: Iterable[WindowsEvent], *, collected_at_utc: str) -> None:
    with conn:
        conn.executemany(
            "INSERT INTO windows_events "
            "(log_name, event_id, time_created_utc, provider, level, summary, collected_at_utc) "
            "VALUES (?, ?, ?, ?, ?, ?, ?)",
            (
                (e.log_name, e.event_id, e.time_created_utc, e.provider, e.level, e.summary, collected_at_utc)
                for e in events
            ),
        )


def get_recent_windows_events(conn: sqlite3.Connection, *, since_utc: str) -> list[WindowsEvent]:
    rows = conn.execute(
        "SELECT log_name, event_id, time_created_utc, provider, level, summary "
        "FROM windows_events WHERE time_created_utc >= ? ORDER BY time_created_utc DESC",
        (since_utc,),
    ).fetchall()
    return [
        WindowsEvent(
            log_name=row["log_name"],
            event_id=row["event_id"],
            time_created_utc=row["time_created_utc"],
            provider=row["provider"],
            level=row["level"],
            summary=row["summary"],
        )
        for row in rows
    ]


# --- alerts --------------------------------------------------------------


def insert_alerts(conn: sqlite3.Connection, scan_id: int | None, alerts: Iterable[Alert], *, now_utc: str) -> None:
    with conn:
        conn.executemany(
            "INSERT INTO alerts "
            "(scan_id, rule_name, level, reason, time_window_start_utc, time_window_end_utc, "
            "related_change_paths_json, related_event_ids_json, limitations, created_at_utc) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                (
                    scan_id,
                    a.rule_name,
                    a.level.value,
                    a.reason,
                    a.time_window_start_utc,
                    a.time_window_end_utc,
                    json.dumps(list(a.related_change_paths)),
                    json.dumps(list(a.related_event_ids)),
                    a.limitations,
                    now_utc,
                )
                for a in alerts
            ),
        )


def get_alerts_for_scan(conn: sqlite3.Connection, scan_id: int) -> list[Alert]:
    rows = conn.execute(
        "SELECT rule_name, level, reason, time_window_start_utc, time_window_end_utc, "
        "related_change_paths_json, related_event_ids_json, limitations "
        "FROM alerts WHERE scan_id = ? ORDER BY id",
        (scan_id,),
    ).fetchall()
    return [
        Alert(
            rule_name=row["rule_name"],
            level=AlertLevel(row["level"]),
            reason=row["reason"],
            time_window_start_utc=row["time_window_start_utc"],
            time_window_end_utc=row["time_window_end_utc"],
            related_change_paths=tuple(json.loads(row["related_change_paths_json"])),
            related_event_ids=tuple(json.loads(row["related_event_ids_json"])),
            limitations=row["limitations"],
        )
        for row in rows
    ]


# --- audit + reports -------------------------------------------------------


def insert_audit_event(conn: sqlite3.Connection, *, event_type: str, detail: str, now_utc: str) -> None:
    with conn:
        conn.execute(
            "INSERT INTO audit_events (event_type, detail, created_at_utc) VALUES (?, ?, ?)",
            (event_type, detail, now_utc),
        )


def insert_report(conn: sqlite3.Connection, *, scan_id: int, fmt: str, path: str, now_utc: str) -> None:
    with conn:
        conn.execute(
            "INSERT INTO reports (scan_id, format, created_at_utc, path) VALUES (?, ?, ?, ?)",
            (scan_id, fmt, now_utc, path),
        )
