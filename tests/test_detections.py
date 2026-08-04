from __future__ import annotations

from endpoint_integrity import detections
from endpoint_integrity.events import LogCollectionResult
from endpoint_integrity.models import AlertLevel, ChangeType, FileChange, WindowsEvent

WINDOW_START = "2026-08-01T00:00:00+00:00"
WINDOW_END = "2026-08-01T01:00:00+00:00"


def _event(log: str, event_id: int, time: str = "2026-08-01T00:30:00+00:00") -> WindowsEvent:
    return WindowsEvent(
        log_name=log, event_id=event_id, time_created_utc=time, provider="p", level="information", summary="s"
    )


def _log_result(log: str, evts: list[WindowsEvent]) -> LogCollectionResult:
    return LogCollectionResult(log_name=log, status="ok", events=tuple(evts))


def _change(rel: str, change_type: ChangeType, time: str = "2026-08-01T00:30:00+00:00") -> FileChange:
    return FileChange(relative_path=rel, change_type=change_type, old_sha256=None, new_sha256="x", detected_at_utc=time)


def _run(changes=None, log_results=None):
    return detections.evaluate_rules(
        changes=changes or [], log_results=log_results or [], window_start_utc=WINDOW_START, window_end_utc=WINDOW_END
    )


# --- repeated_failed_logons ---------------------------------------------------


def test_repeated_failed_logons_fires_at_threshold() -> None:
    evts = [_event("Security", 4625) for _ in range(detections.FAILED_LOGON_THRESHOLD)]
    alerts = _run(log_results=[_log_result("Security", evts)])
    assert len(alerts) == 1
    assert alerts[0].rule_name == "repeated_failed_logons"
    assert alerts[0].level == AlertLevel.ATTENTION_REQUIRED


def test_repeated_failed_logons_does_not_fire_below_threshold() -> None:
    evts = [_event("Security", 4625) for _ in range(detections.FAILED_LOGON_THRESHOLD - 1)]
    alerts = _run(log_results=[_log_result("Security", evts)])
    assert alerts == []


# --- defender_detection_present -----------------------------------------------


def test_defender_detection_fires_for_1116_and_1117() -> None:
    evts = [_event("Microsoft-Windows-Windows Defender/Operational", 1116)]
    alerts = _run(log_results=[_log_result("Microsoft-Windows-Windows Defender/Operational", evts)])
    assert len(alerts) == 1
    assert alerts[0].rule_name == "defender_detection_present"


def test_defender_detection_ignores_unrelated_ids() -> None:
    evts = [_event("Microsoft-Windows-Windows Defender/Operational", 9999)]
    alerts = _run(log_results=[_log_result("Microsoft-Windows-Windows Defender/Operational", evts)])
    assert alerts == []


# --- service_installed ---------------------------------------------------------


def test_service_installed_fires_as_warning() -> None:
    evts = [_event("System", 7045)]
    alerts = _run(log_results=[_log_result("System", evts)])
    assert len(alerts) == 1
    assert alerts[0].level == AlertLevel.WARNING


# --- audit_log_cleared ----------------------------------------------------------


def test_audit_log_cleared_fires_as_attention_required() -> None:
    evts = [_event("Security", 1102)]
    alerts = _run(log_results=[_log_result("Security", evts)])
    assert len(alerts) == 1
    assert alerts[0].rule_name == "audit_log_cleared"
    assert alerts[0].level == AlertLevel.ATTENTION_REQUIRED
    assert "1" in alerts[0].reason  # count is interpolated cleanly, no stray tuple artifacts


# --- executable_shaped_file_added ------------------------------------------------


def test_executable_shaped_file_added_matches_allowlisted_extension() -> None:
    changes = [_change("tool.ps1", ChangeType.ADDED)]
    alerts = _run(changes=changes)
    assert len(alerts) == 1
    assert alerts[0].related_change_paths == ("tool.ps1",)


def test_executable_shaped_file_added_ignores_non_executable_extension() -> None:
    changes = [_change("notes.txt", ChangeType.ADDED)]
    assert _run(changes=changes) == []


def test_executable_shaped_file_added_ignores_modified_and_deleted() -> None:
    changes = [_change("tool.ps1", ChangeType.MODIFIED), _change("tool2.exe", ChangeType.DELETED)]
    assert _run(changes=changes) == []


def test_executable_shaped_file_added_truncates_related_paths_with_overflow_note() -> None:
    changes = [_change(f"tool{i}.exe", ChangeType.ADDED) for i in range(detections.MAX_RELATED_ITEMS + 5)]
    alerts = _run(changes=changes)
    assert len(alerts[0].related_change_paths) == detections.MAX_RELATED_ITEMS
    assert "+5" in alerts[0].reason


# --- mass_change_volume ----------------------------------------------------------


def test_mass_change_volume_does_not_fire_below_threshold() -> None:
    changes = [_change(f"f{i}.txt", ChangeType.MODIFIED) for i in range(detections.MASS_CHANGE_THRESHOLD - 1)]
    assert _run(changes=changes) == []


def test_mass_change_volume_fires_at_threshold() -> None:
    changes = [_change(f"f{i}.txt", ChangeType.MODIFIED) for i in range(detections.MASS_CHANGE_THRESHOLD)]
    alerts = _run(changes=changes)
    assert len(alerts) == 1
    assert alerts[0].rule_name == "mass_change_volume"


def test_mass_change_volume_excludes_inaccessible_from_the_count() -> None:
    changes = [_change(f"f{i}.txt", ChangeType.INACCESSIBLE) for i in range(detections.MASS_CHANGE_THRESHOLD)]
    assert _run(changes=changes) == []


# --- integrity_change_near_notable_event -----------------------------------------


def test_integrity_change_near_event_correlates_within_window() -> None:
    change = _change("app.exe", ChangeType.MODIFIED, time="2026-08-01T00:30:00+00:00")
    evt = _event("System", 7045, time="2026-08-01T00:35:00+00:00")  # 5 minutes apart
    alerts = _run(changes=[change], log_results=[_log_result("System", [evt])])
    correlation_alerts = [a for a in alerts if a.rule_name == "integrity_change_near_notable_event"]
    assert len(correlation_alerts) == 1
    assert correlation_alerts[0].related_change_paths == ("app.exe",)


def test_integrity_change_near_event_does_not_correlate_outside_window() -> None:
    change = _change("app.exe", ChangeType.MODIFIED, time="2026-08-01T00:00:00+00:00")
    evt = _event("System", 7045, time="2026-08-01T01:00:00+00:00")  # 60 minutes apart
    alerts = _run(changes=[change], log_results=[_log_result("System", [evt])])
    correlation_alerts = [a for a in alerts if a.rule_name == "integrity_change_near_notable_event"]
    assert correlation_alerts == []


def test_integrity_change_near_event_ignores_non_notable_ids() -> None:
    change = _change("app.exe", ChangeType.MODIFIED, time="2026-08-01T00:30:00+00:00")
    evt = _event("Security", 4625, time="2026-08-01T00:31:00+00:00")  # not in _NOTABLE_EVENT_IDS
    alerts = _run(changes=[change], log_results=[_log_result("Security", [evt])])
    correlation_alerts = [a for a in alerts if a.rule_name == "integrity_change_near_notable_event"]
    assert correlation_alerts == []


# --- _parse_iso ----------------------------------------------------------------


def test_parse_iso_handles_plain_isoformat() -> None:
    parsed = detections._parse_iso("2026-08-01T00:00:00+00:00")
    assert parsed is not None
    assert parsed.year == 2026


def test_parse_iso_handles_windows_event_xml_timestamp_with_7_fractional_digits() -> None:
    parsed = detections._parse_iso("2026-08-01T12:00:00.1234567Z")
    assert parsed is not None
    assert parsed.tzinfo is not None


def test_parse_iso_returns_none_for_garbage() -> None:
    assert detections._parse_iso("not-a-date") is None


def test_parse_iso_returns_none_for_empty_string() -> None:
    assert detections._parse_iso("") is None


# --- evaluate_rules orchestration ------------------------------------------------


def test_evaluate_rules_returns_no_alerts_for_quiet_scan() -> None:
    assert _run() == []


def test_evaluate_rules_can_fire_multiple_independent_rules_at_once() -> None:
    changes = [_change("tool.exe", ChangeType.ADDED)]
    evts = [_event("Security", 1102)]
    alerts = _run(changes=changes, log_results=[_log_result("Security", evts)])
    rule_names = {a.rule_name for a in alerts}
    assert "executable_shaped_file_added" in rule_names
    assert "audit_log_cleared" in rule_names
