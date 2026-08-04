"""Read-only collection of a small, documented set of Windows events.

Every (log, event ID) pair handled here is a long-standing, publicly
documented Windows event — see ``docs/architecture.md`` for the Microsoft
reference for each one. Collection is best-effort and never required for the
tool's core file-integrity features: each log degrades independently to a
clear "no events" / "permission denied" / "unavailable" status instead of
failing the whole run, since the Security log in particular commonly
requires elevated rights or Event Log Readers membership that a normal user
running this tool may not have.
"""

from __future__ import annotations

import json
import re

# subprocess: invoked below with a fixed argv list, never shell=True.
import subprocess  # nosec

# xml.etree.ElementTree: parses this process's own local Get-WinEvent XML
# output (see the call site below), not network or otherwise untrusted input.
import xml.etree.ElementTree as ET  # nosec
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

from endpoint_integrity.models import WindowsEvent

_NS = {"e": "http://schemas.microsoft.com/win/2004/08/events/event"}
_EVENT_XML_RE = re.compile(r"<Event\b[\s\S]*?</Event>")
_LEVEL_NAMES = {"1": "critical", "2": "error", "3": "warning", "4": "information", "0": "log_always"}
_ERROR_MARKER = "EIM_ERROR_JSON:"

# Win32 E_ACCESSDENIED (0x80070005), the HResult .NET reports for access-denied
# conditions regardless of the OS display language. Get-WinEvent's own "no
# matching events" / "no such log" errors are locale-dependent free text with a
# generic, indistinguishable HResult, so this tool never pattern-matches that
# text — it disambiguates those two cases by checking log existence instead
# (see PS_TEMPLATE below), which is not language-dependent.
_ACCESS_DENIED_HRESULT = -2147024891

TIMEOUT_SECONDS = 30

# (log_name, event_id) -> short documented meaning (Brazilian Portuguese, for report display).
KNOWN_EVENTS: dict[tuple[str, int], str] = {
    ("Security", 4625): "Falha de logon de conta",
    ("Security", 4720): "Conta de usuário criada",
    ("Security", 4732): "Membro adicionado a um grupo local com privilégios de segurança",
    ("Security", 1102): "O log de auditoria foi limpo",
    ("System", 7045): "Um serviço foi instalado no sistema",
    ("System", 6008): "O desligamento anterior do sistema foi inesperado",
    ("System", 41): "O sistema reiniciou sem um desligamento limpo (Kernel-Power)",
    (
        "Microsoft-Windows-Windows Defender/Operational",
        1116,
    ): "Microsoft Defender detectou malware ou software potencialmente indesejado",
    (
        "Microsoft-Windows-Windows Defender/Operational",
        1117,
    ): "Microsoft Defender tomou uma ação sobre uma detecção",
}

ALLOWED_LOGS: tuple[str, ...] = tuple(sorted({log for log, _ in KNOWN_EVENTS}))


@dataclass(frozen=True, slots=True)
class LogCollectionResult:
    log_name: str
    status: str  # "ok" | "no_events" | "permission_denied" | "unavailable"
    events: tuple[WindowsEvent, ...]
    detail: str | None = None


def collect_recent_events(hours: int) -> list[LogCollectionResult]:
    if hours <= 0 or hours > 24 * 30:
        raise ValueError("hours must be between 1 and 720")

    start_time = (datetime.now(UTC) - timedelta(hours=hours)).strftime("%Y-%m-%dT%H:%M:%SZ")
    return [_collect_one_log(log_name, start_time) for log_name in ALLOWED_LOGS]


def _ps_escape(value: str) -> str:
    return value.replace("'", "''")


def _collect_one_log(log_name: str, start_time_iso: str) -> LogCollectionResult:
    event_ids = sorted(eid for (log, eid) in KNOWN_EVENTS if log == log_name)
    ps_filter = "@{{LogName='{log}'; Id={ids}; StartTime=[datetime]::Parse('{start}').ToUniversalTime()}}".format(
        log=_ps_escape(log_name),
        ids=",".join(str(i) for i in event_ids),
        start=start_time_iso,
    )
    escaped_log_name = _ps_escape(log_name)
    # On error, do NOT rely on Get-WinEvent's exception message: it is
    # localized to the OS display language and its "no matching events" and
    # "no such log" errors share the same generic .NET exception type and
    # HResult. Disambiguate with a second, structural check (-ListLog) instead
    # of text matching, and report structured JSON so Python never has to
    # parse human-readable, language-dependent text.
    command = (
        "$ErrorActionPreference = 'Stop'; "
        f"try {{ $evts = Get-WinEvent -FilterHashtable {ps_filter} -ErrorAction Stop; "
        "$evts | ForEach-Object { $_.ToXml() } } "
        "catch { "
        f"$logExists = $null -ne (Get-WinEvent -ListLog '{escaped_log_name}' -ErrorAction SilentlyContinue); "
        "$info = [PSCustomObject]@{ "
        "ExceptionType = $_.Exception.GetType().FullName; "
        "HResult = $_.Exception.HResult; "
        "LogExists = $logExists }; "
        f"Write-Output ('{_ERROR_MARKER}' + ($info | ConvertTo-Json -Compress)); exit 1 "
        "}"
    )

    try:
        # Fixed argv list built entirely from this module's own constants and an
        # escaped log name (see _ps_escape); never shell=True, never a
        # caller-supplied executable path.
        completed = subprocess.run(  # nosec
            ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", command],
            capture_output=True,
            text=True,
            timeout=TIMEOUT_SECONDS,
            check=False,
        )
    except subprocess.TimeoutExpired:
        return LogCollectionResult(log_name, "unavailable", (), detail="timeout")
    except OSError as exc:
        return LogCollectionResult(log_name, "unavailable", (), detail=str(exc))

    if completed.returncode != 0:
        return _classify_failure(log_name, completed.stdout or "", completed.stderr or "")

    stdout = completed.stdout or ""
    if not stdout.strip():
        return LogCollectionResult(log_name, "no_events", ())

    return LogCollectionResult(log_name, "ok", tuple(_parse_events_xml(stdout, log_name)))


def _classify_failure(log_name: str, stdout: str, stderr: str) -> LogCollectionResult:
    marker_index = stdout.find(_ERROR_MARKER)
    if marker_index == -1:
        detail = (stdout.strip() or stderr.strip() or "unknown_error")[:200]
        return LogCollectionResult(log_name, "unavailable", (), detail=detail)

    raw_json = stdout[marker_index + len(_ERROR_MARKER) :].strip()
    try:
        info = json.loads(raw_json)
    except json.JSONDecodeError:
        return LogCollectionResult(log_name, "unavailable", (), detail=raw_json[:200] or "unparseable_error")

    hresult = info.get("HResult")
    log_exists = info.get("LogExists")

    if hresult == _ACCESS_DENIED_HRESULT:
        return LogCollectionResult(
            log_name, "permission_denied", (), detail="access denied reading this log with the current account"
        )
    if log_exists is False:
        return LogCollectionResult(log_name, "unavailable", (), detail="log does not exist on this machine")
    if log_exists is True:
        # Get-WinEvent throws when a -FilterHashtable query matches zero events;
        # a generic exception on a log that does exist is that case.
        return LogCollectionResult(log_name, "no_events", ())

    exception_type = info.get("ExceptionType", "unknown")
    return LogCollectionResult(log_name, "unavailable", (), detail=f"unclassified error ({exception_type})")


def _parse_events_xml(raw: str, log_name: str) -> list[WindowsEvent]:
    events: list[WindowsEvent] = []
    for match in _EVENT_XML_RE.finditer(raw):
        try:
            # XML comes from this process's own Get-WinEvent call above (local
            # Event Log service), not from network or otherwise untrusted input.
            root = ET.fromstring(match.group(0))  # nosec
        except ET.ParseError:
            continue

        system = root.find("e:System", _NS)
        if system is None:
            continue

        event_id_el = system.find("e:EventID", _NS)
        time_el = system.find("e:TimeCreated", _NS)
        provider_el = system.find("e:Provider", _NS)
        level_el = system.find("e:Level", _NS)

        try:
            event_id = int(event_id_el.text) if event_id_el is not None and event_id_el.text else 0
        except ValueError:
            event_id = 0

        time_created = time_el.get("SystemTime") if time_el is not None else None
        provider = (provider_el.get("Name") if provider_el is not None else None) or "desconhecido"
        level_code = level_el.text if level_el is not None else None

        events.append(
            WindowsEvent(
                log_name=log_name,
                event_id=event_id,
                time_created_utc=time_created or "",
                provider=provider,
                level=_LEVEL_NAMES.get(level_code or "", level_code or "desconhecido"),
                summary=KNOWN_EVENTS.get((log_name, event_id), f"Evento {event_id}"),
            )
        )
    return events
