from __future__ import annotations

import sqlite3

from endpoint_integrity import storage
from endpoint_integrity.models import Alert, AlertLevel, FileRecord

_TABLES = {
    "monitored_roots",
    "baselines",
    "baseline_files",
    "scans",
    "changes",
    "windows_events",
    "alerts",
    "audit_events",
    "reports",
}


def test_init_db_creates_all_tables(conn: sqlite3.Connection) -> None:
    rows = conn.execute("SELECT name FROM sqlite_master WHERE type = 'table'").fetchall()
    names = {row["name"] for row in rows}
    assert _TABLES <= names


def test_init_db_is_idempotent(conn: sqlite3.Connection) -> None:
    storage.init_db(conn)  # second call must not raise or duplicate anything
    rows = conn.execute("SELECT name FROM sqlite_master WHERE type = 'table'").fetchall()
    assert {row["name"] for row in rows if row["name"] in _TABLES} == _TABLES


def test_foreign_keys_pragma_is_enabled(conn: sqlite3.Connection) -> None:
    assert conn.execute("PRAGMA foreign_keys").fetchone()[0] == 1


def test_get_or_create_monitored_root_is_idempotent(conn: sqlite3.Connection) -> None:
    first = storage.get_or_create_monitored_root(
        conn, display_name="Raiz", root_path="C:/somewhere", now_utc="2026-01-01T00:00:00+00:00"
    )
    second = storage.get_or_create_monitored_root(
        conn, display_name="Raiz (outro nome)", root_path="C:/somewhere", now_utc="2026-01-01T00:00:01+00:00"
    )
    assert first == second
    count = conn.execute("SELECT COUNT(*) FROM monitored_roots").fetchone()[0]
    assert count == 1


def test_insert_baseline_and_get_baseline_files_roundtrip(conn: sqlite3.Connection) -> None:
    root_id = storage.get_or_create_monitored_root(
        conn, display_name="Raiz", root_path="C:/x", now_utc="2026-01-01T00:00:00+00:00"
    )
    files = [
        FileRecord("a.txt", 10, "2026-01-01T00:00:00+00:00", "hash-a"),
        FileRecord("sub/b.txt", 20, "2026-01-01T00:00:00+00:00", "hash-b"),
    ]
    baseline_id = storage.insert_baseline(
        conn, monitored_root_id=root_id, now_utc="2026-01-01T00:00:00+00:00", exclusions=["*.tmp"], files=files
    )

    fetched = storage.get_baseline_files(conn, baseline_id)

    assert set(fetched) == {"a.txt", "sub/b.txt"}
    assert fetched["a.txt"].sha256 == "hash-a"


def test_insert_alerts_roundtrips_json_encoded_lists(conn: sqlite3.Connection) -> None:
    root_id = storage.get_or_create_monitored_root(
        conn, display_name="Raiz", root_path="C:/y", now_utc="2026-01-01T00:00:00+00:00"
    )
    baseline_id = storage.insert_baseline(
        conn, monitored_root_id=root_id, now_utc="2026-01-01T00:00:00+00:00", exclusions=[], files=[]
    )
    scan_id = storage.insert_scan(conn, baseline_id=baseline_id, started_at_utc="2026-01-01T00:00:00+00:00")

    alert = Alert(
        rule_name="mass_change_volume",
        level=AlertLevel.WARNING,
        reason="motivo",
        time_window_start_utc="2026-01-01T00:00:00+00:00",
        time_window_end_utc="2026-01-01T00:01:00+00:00",
        related_change_paths=("a.txt", "b.txt"),
        related_event_ids=(7045, 1102),
        limitations="limite de teste",
    )
    storage.insert_alerts(conn, scan_id, [alert], now_utc="2026-01-01T00:01:00+00:00")

    [fetched] = storage.get_alerts_for_scan(conn, scan_id)
    assert fetched.related_change_paths == ("a.txt", "b.txt")
    assert fetched.related_event_ids == (7045, 1102)
    assert fetched.level == AlertLevel.WARNING


def test_relative_path_with_sql_metacharacters_survives_roundtrip(conn: sqlite3.Connection) -> None:
    root_id = storage.get_or_create_monitored_root(
        conn, display_name="Raiz", root_path="C:/z", now_utc="2026-01-01T00:00:00+00:00"
    )
    tricky_name = "arquivo'; DROP TABLE baselines; --.txt"
    files = [FileRecord(tricky_name, 1, "2026-01-01T00:00:00+00:00", "hash")]
    baseline_id = storage.insert_baseline(
        conn, monitored_root_id=root_id, now_utc="2026-01-01T00:00:00+00:00", exclusions=[], files=files
    )

    fetched = storage.get_baseline_files(conn, baseline_id)

    assert tricky_name in fetched
    tables = {row["name"] for row in conn.execute("SELECT name FROM sqlite_master WHERE type = 'table'")}
    assert "baselines" in tables


def test_get_scan_summary_uses_display_name_not_path(conn: sqlite3.Connection) -> None:
    root_id = storage.get_or_create_monitored_root(
        conn, display_name="Nome de exibição", root_path="C:/private/absolute/path", now_utc="2026-01-01T00:00:00+00:00"
    )
    baseline_id = storage.insert_baseline(
        conn, monitored_root_id=root_id, now_utc="2026-01-01T00:00:00+00:00", exclusions=[], files=[]
    )
    scan_id = storage.insert_scan(conn, baseline_id=baseline_id, started_at_utc="2026-01-01T00:00:00+00:00")
    storage.finish_scan(conn, scan_id, finished_at_utc="2026-01-01T00:00:01+00:00")

    summary = storage.get_scan_summary(conn, scan_id)

    assert summary is not None
    assert summary.monitored_root_display_name == "Nome de exibição"


def test_get_scan_summary_missing_scan_returns_none(conn: sqlite3.Connection) -> None:
    assert storage.get_scan_summary(conn, 9999) is None
