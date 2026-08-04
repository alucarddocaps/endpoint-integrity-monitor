from __future__ import annotations

import json
import sqlite3

from endpoint_integrity import reports, storage
from endpoint_integrity.models import Alert, AlertLevel, ChangeType, FileChange


def _make_scan(conn: sqlite3.Connection, display_name: str = "Demo") -> int:
    root_id = storage.get_or_create_monitored_root(
        conn, display_name=display_name, root_path="C:/private/path", now_utc="2026-01-01T00:00:00+00:00"
    )
    baseline_id = storage.insert_baseline(
        conn, monitored_root_id=root_id, now_utc="2026-01-01T00:00:00+00:00", exclusions=[], files=[]
    )
    scan_id = storage.insert_scan(conn, baseline_id=baseline_id, started_at_utc="2026-01-01T00:00:00+00:00")
    storage.finish_scan(conn, scan_id, finished_at_utc="2026-01-01T00:01:00+00:00")
    return scan_id


def test_build_report_data_missing_scan_raises_value_error(conn: sqlite3.Connection) -> None:
    import pytest

    with pytest.raises(ValueError):
        reports.build_report_data(conn, 9999)


def test_render_terminal_shows_placeholders_when_empty(conn: sqlite3.Connection) -> None:
    scan_id = _make_scan(conn)
    data = reports.build_report_data(conn, scan_id)

    text = reports.render_terminal(data)

    assert "Nenhum alerta gerado por esta varredura." in text
    assert "Nenhuma alteração detectada." in text
    assert f"Scan #{scan_id}" in text


def test_render_json_round_trips_scan_and_change_data(conn: sqlite3.Connection) -> None:
    scan_id = _make_scan(conn)
    storage.insert_changes(
        conn,
        scan_id,
        [FileChange("a.txt", ChangeType.ADDED, None, "hash-a", "2026-01-01T00:00:30+00:00")],
    )

    data = reports.build_report_data(conn, scan_id)
    payload = json.loads(reports.render_json(data))

    assert payload["scan"]["scan_id"] == scan_id
    assert payload["changes"][0]["relative_path"] == "a.txt"
    assert payload["changes"][0]["change_type"] == "added"


def test_render_html_escapes_hostile_content_in_change_path(conn: sqlite3.Connection) -> None:
    scan_id = _make_scan(conn)
    hostile_path = "<script>alert(1)</script>.txt"
    storage.insert_changes(
        conn,
        scan_id,
        [FileChange(hostile_path, ChangeType.ADDED, None, "hash", "2026-01-01T00:00:30+00:00")],
    )

    data = reports.build_report_data(conn, scan_id)
    html_out = reports.render_html(data)

    assert "<script>alert(1)</script>" not in html_out
    assert "&lt;script&gt;" in html_out


def test_render_html_escapes_hostile_content_in_alert_reason(conn: sqlite3.Connection) -> None:
    scan_id = _make_scan(conn)
    hostile_alert = Alert(
        rule_name="test_rule",
        level=AlertLevel.WARNING,
        reason="<img src=x onerror=alert(1)>",
        time_window_start_utc="2026-01-01T00:00:00+00:00",
        time_window_end_utc="2026-01-01T00:01:00+00:00",
    )
    storage.insert_alerts(conn, scan_id, [hostile_alert], now_utc="2026-01-01T00:01:00+00:00")

    data = reports.build_report_data(conn, scan_id)
    html_out = reports.render_html(data)

    assert "<img src=x" not in html_out
    assert "&lt;img" in html_out


def test_report_never_leaks_absolute_root_path(conn: sqlite3.Connection) -> None:
    scan_id = _make_scan(conn, display_name="Nome de exibição segura")

    data = reports.build_report_data(conn, scan_id)
    terminal_out = reports.render_terminal(data)
    json_out = reports.render_json(data)
    html_out = reports.render_html(data)

    for output in (terminal_out, json_out, html_out):
        assert "C:/private/path" not in output
        assert "Nome de exibição segura" in output


def test_alerts_are_sorted_attention_required_first(conn: sqlite3.Connection) -> None:
    scan_id = _make_scan(conn)
    warning = Alert(
        rule_name="warn_rule", level=AlertLevel.WARNING, reason="r1",
        time_window_start_utc="2026-01-01T00:00:00+00:00", time_window_end_utc="2026-01-01T00:01:00+00:00",
    )
    attention = Alert(
        rule_name="attn_rule", level=AlertLevel.ATTENTION_REQUIRED, reason="r2",
        time_window_start_utc="2026-01-01T00:00:00+00:00", time_window_end_utc="2026-01-01T00:01:00+00:00",
    )
    storage.insert_alerts(conn, scan_id, [warning, attention], now_utc="2026-01-01T00:01:00+00:00")

    data = reports.build_report_data(conn, scan_id)

    assert [a.rule_name for a in data.alerts] == ["attn_rule", "warn_rule"]
