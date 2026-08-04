from __future__ import annotations

import json
import subprocess

import pytest

from endpoint_integrity import events

_SAMPLE_EVENT_XML = (
    "<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'>"
    "<System><Provider Name='Microsoft-Windows-Security-Auditing'/>"
    "<EventID>4625</EventID><Level>0</Level>"
    "<TimeCreated SystemTime='2026-08-01T12:00:00.1234567Z'/></System>"
    "<EventData/></Event>"
)


def test_parse_events_xml_extracts_fields() -> None:
    result = events._parse_events_xml(_SAMPLE_EVENT_XML, "Security")

    assert len(result) == 1
    event = result[0]
    assert event.log_name == "Security"
    assert event.event_id == 4625
    assert event.provider == "Microsoft-Windows-Security-Auditing"
    assert event.time_created_utc == "2026-08-01T12:00:00.1234567Z"
    assert event.summary == events.KNOWN_EVENTS[("Security", 4625)]


def test_parse_events_xml_ignores_malformed_fragments() -> None:
    result = events._parse_events_xml("<Event>not well formed", "Security")
    assert result == []


def test_parse_events_xml_handles_multiple_events_in_one_stream() -> None:
    stream = _SAMPLE_EVENT_XML + _SAMPLE_EVENT_XML
    result = events._parse_events_xml(stream, "Security")
    assert len(result) == 2


def test_classify_failure_access_denied_is_locale_independent() -> None:
    payload = json.dumps({"ExceptionType": "System.UnauthorizedAccessException",
                           "HResult": events._ACCESS_DENIED_HRESULT, "LogExists": True})
    stdout = events._ERROR_MARKER + payload

    result = events._classify_failure("Security", stdout, "")

    assert result.status == "permission_denied"
    assert result.events == ()


def test_classify_failure_log_missing_is_unavailable() -> None:
    payload = json.dumps({"ExceptionType": "System.Exception", "HResult": -2146233088, "LogExists": False})
    stdout = events._ERROR_MARKER + payload

    result = events._classify_failure("NoSuchLog", stdout, "")

    assert result.status == "unavailable"


def test_classify_failure_log_exists_but_no_matching_events() -> None:
    payload = json.dumps({"ExceptionType": "System.Exception", "HResult": -2146233088, "LogExists": True})
    stdout = events._ERROR_MARKER + payload

    result = events._classify_failure("System", stdout, "")

    assert result.status == "no_events"
    assert result.events == ()


def test_classify_failure_missing_marker_falls_back_gracefully() -> None:
    result = events._classify_failure("System", "some unrelated stdout", "some stderr text")

    assert result.status == "unavailable"
    assert result.detail is not None


def test_classify_failure_unparseable_json_falls_back_gracefully() -> None:
    stdout = events._ERROR_MARKER + "{not valid json"

    result = events._classify_failure("System", stdout, "")

    assert result.status == "unavailable"


def test_collect_recent_events_rejects_out_of_range_hours() -> None:
    with pytest.raises(ValueError):
        events.collect_recent_events(0)
    with pytest.raises(ValueError):
        events.collect_recent_events(24 * 30 + 1)


def test_collect_recent_events_queries_every_allowed_log(monkeypatch) -> None:
    calls = []

    def fake_run(cmd, **kwargs):
        calls.append(cmd)
        return subprocess.CompletedProcess(cmd, returncode=0, stdout="", stderr="")

    monkeypatch.setattr(subprocess, "run", fake_run)

    results = events.collect_recent_events(24)

    assert {r.log_name for r in results} == set(events.ALLOWED_LOGS)
    assert len(calls) == len(events.ALLOWED_LOGS)
    assert all(r.status == "no_events" for r in results)


def test_collect_recent_events_handles_timeout_without_raising(monkeypatch) -> None:
    def fake_run(cmd, **kwargs):
        raise subprocess.TimeoutExpired(cmd, kwargs.get("timeout", 30))

    monkeypatch.setattr(subprocess, "run", fake_run)

    results = events.collect_recent_events(24)

    assert all(r.status == "unavailable" and r.detail == "timeout" for r in results)


def test_collect_recent_events_parses_successful_output(monkeypatch) -> None:
    def fake_run(cmd, **kwargs):
        return subprocess.CompletedProcess(cmd, returncode=0, stdout=_SAMPLE_EVENT_XML, stderr="")

    monkeypatch.setattr(subprocess, "run", fake_run)

    results = events.collect_recent_events(24)

    security_result = next(r for r in results if r.log_name == "Security")
    assert security_result.status == "ok"
    assert len(security_result.events) == 1


def test_collect_recent_events_never_shells_out_through_shell_true(monkeypatch) -> None:
    captured_kwargs = {}

    def fake_run(cmd, **kwargs):
        captured_kwargs.update(kwargs)
        return subprocess.CompletedProcess(cmd, returncode=0, stdout="", stderr="")

    monkeypatch.setattr(subprocess, "run", fake_run)
    events.collect_recent_events(1)

    assert captured_kwargs.get("shell") is not True


def test_ps_escape_doubles_single_quotes() -> None:
    assert events._ps_escape("O'Brien") == "O''Brien"
