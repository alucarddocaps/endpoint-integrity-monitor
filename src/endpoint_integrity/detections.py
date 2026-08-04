"""Transparent, rule-based observations over scan changes and collected events.

Every rule here does exactly one documented thing and states its own
threshold in the alert text. None of these rules produce a risk score, and
none of them claim malware, compromise, or attack — they surface an
observation (a count, a pattern, a timing coincidence) and leave the
interpretation to the person reading the report. Detection logic lives only
in this module so the full rule set can be read, tested and reasoned about
in one place.
"""

from __future__ import annotations

import re
from datetime import UTC, datetime, timedelta

from endpoint_integrity.events import LogCollectionResult
from endpoint_integrity.models import Alert, AlertLevel, ChangeType, FileChange, WindowsEvent

FAILED_LOGON_THRESHOLD = 5
MASS_CHANGE_THRESHOLD = 50
CORRELATION_WINDOW_MINUTES = 15
MAX_RELATED_ITEMS = 25

# File extensions that are executable-shaped. Presence here is a heuristic
# about what a file *is*, never a claim about what it *does*.
EXECUTABLE_SHAPED_EXTENSIONS = frozenset(
    {".exe", ".dll", ".ps1", ".bat", ".cmd", ".vbs", ".scr", ".msi", ".js", ".jar"}
)

_NOTABLE_EVENT_IDS = {7045, 1102, 1116, 1117}


def evaluate_rules(
    *,
    changes: list[FileChange],
    log_results: list[LogCollectionResult],
    window_start_utc: str,
    window_end_utc: str,
) -> list[Alert]:
    """Run every detection rule and return every alert they raise, in a fixed order."""
    all_events = [event for result in log_results for event in result.events]

    alerts: list[Alert] = []
    alerts += _rule_repeated_failed_logons(all_events, window_start_utc, window_end_utc)
    alerts += _rule_defender_detection(all_events, window_start_utc, window_end_utc)
    alerts += _rule_service_installed(all_events, window_start_utc, window_end_utc)
    alerts += _rule_audit_log_cleared(all_events, window_start_utc, window_end_utc)
    alerts += _rule_suspicious_added_executable(changes, window_start_utc, window_end_utc)
    alerts += _rule_mass_change_volume(changes, window_start_utc, window_end_utc)
    alerts += _rule_integrity_change_near_event(changes, all_events, window_start_utc, window_end_utc)
    return alerts


def _rule_repeated_failed_logons(
    events: list[WindowsEvent], window_start: str, window_end: str
) -> list[Alert]:
    matches = [e for e in events if e.log_name == "Security" and e.event_id == 4625]
    if len(matches) < FAILED_LOGON_THRESHOLD:
        return []
    return [
        Alert(
            rule_name="repeated_failed_logons",
            level=AlertLevel.ATTENTION_REQUIRED,
            reason=(
                f"{len(matches)} evento(s) de falha de logon (Security, ID 4625) foram "
                f"observados entre {window_start} e {window_end}, no limite ou acima do "
                f"limite configurado de {FAILED_LOGON_THRESHOLD}. Esta é uma contagem "
                "bruta, não uma conclusão — revise os nomes de conta e os endereços de "
                "origem diretamente no log de segurança para avaliar se isso reflete um "
                "usuário autorizado, um serviço mal configurado ou tentativas de acesso "
                "não autorizado."
            ),
            time_window_start_utc=window_start,
            time_window_end_utc=window_end,
            related_event_ids=(4625,),
        )
    ]


def _rule_defender_detection(events: list[WindowsEvent], window_start: str, window_end: str) -> list[Alert]:
    matches = [
        e for e in events if e.log_name.startswith("Microsoft-Windows-Windows Defender") and e.event_id in (1116, 1117)
    ]
    if not matches:
        return []
    ids = tuple(sorted({e.event_id for e in matches}))
    return [
        Alert(
            rule_name="defender_detection_present",
            level=AlertLevel.ATTENTION_REQUIRED,
            reason=(
                f"{len(matches)} evento(s) do Microsoft Defender (ID {', '.join(str(i) for i in ids)}) "
                f"foram registrados entre {window_start} e {window_end}. Este alerta apenas "
                "expõe as entradas do próprio log de eventos do Defender — consulte a "
                "Central de Segurança do Windows ou o aplicativo do Defender para o "
                "detalhe autoritativo da detecção e o status de remediação."
            ),
            time_window_start_utc=window_start,
            time_window_end_utc=window_end,
            related_event_ids=ids,
        )
    ]


def _rule_service_installed(events: list[WindowsEvent], window_start: str, window_end: str) -> list[Alert]:
    matches = [e for e in events if e.log_name == "System" and e.event_id == 7045]
    if not matches:
        return []
    return [
        Alert(
            rule_name="service_installed",
            level=AlertLevel.WARNING,
            reason=(
                f"{len(matches)} evento(s) de instalação de serviço (System, ID 7045) foram "
                f"observados entre {window_start} e {window_end}. A instalação de serviços é "
                "rotineira durante a instalação legítima de software e atualizações do "
                "Windows; revise o nome do serviço e o caminho do executável apenas se não "
                "corresponder à atividade esperada."
            ),
            time_window_start_utc=window_start,
            time_window_end_utc=window_end,
            related_event_ids=(7045,),
        )
    ]


def _rule_audit_log_cleared(events: list[WindowsEvent], window_start: str, window_end: str) -> list[Alert]:
    matches = [e for e in events if e.log_name == "Security" and e.event_id == 1102]
    if not matches:
        return []
    return [
        Alert(
            rule_name="audit_log_cleared",
            level=AlertLevel.ATTENTION_REQUIRED,
            reason=(
                f"O log de auditoria de segurança foi limpo {len(matches)} vez(es) (ID 1102) "
                f"entre {window_start} e {window_end}. Limpar o log de auditoria remove as "
                "evidências necessárias para revisar o que aconteceu antes da limpeza, e é "
                "um passo conhecido para encobrir rastros — confirme quem executou essa "
                "ação e por quê."
            ),
            time_window_start_utc=window_start,
            time_window_end_utc=window_end,
            related_event_ids=(1102,),
        )
    ]


def _rule_suspicious_added_executable(
    changes: list[FileChange], window_start: str, window_end: str
) -> list[Alert]:
    matches = [
        c
        for c in changes
        if c.change_type == ChangeType.ADDED and _extension_of(c.relative_path) in EXECUTABLE_SHAPED_EXTENSIONS
    ]
    if not matches:
        return []
    shown = tuple(c.relative_path for c in matches[:MAX_RELATED_ITEMS])
    overflow = len(matches) - len(shown)
    overflow_note = f" (+{overflow} não listado(s))" if overflow > 0 else ""
    return [
        Alert(
            rule_name="executable_shaped_file_added",
            level=AlertLevel.WARNING,
            reason=(
                f"{len(matches)} novo(s) arquivo(s) com extensão de formato executável "
                f"(ex.: .exe, .dll, .ps1) apareceram na raiz monitorada entre "
                f"{window_start} e {window_end}{overflow_note}. Esta é uma heurística de "
                "extensão de nome de arquivo, não uma análise de conteúdo — não significa "
                "que o arquivo é malicioso, apenas que é um tipo de arquivo que vale uma "
                "checagem manual."
            ),
            time_window_start_utc=window_start,
            time_window_end_utc=window_end,
            related_change_paths=shown,
            limitations="Detectado apenas pela extensão do arquivo; o conteúdo não foi analisado.",
        )
    ]


def _rule_mass_change_volume(changes: list[FileChange], window_start: str, window_end: str) -> list[Alert]:
    relevant = [c for c in changes if c.change_type != ChangeType.INACCESSIBLE]
    if len(relevant) < MASS_CHANGE_THRESHOLD:
        return []
    shown = tuple(c.relative_path for c in relevant[:MAX_RELATED_ITEMS])
    return [
        Alert(
            rule_name="mass_change_volume",
            level=AlertLevel.WARNING,
            reason=(
                f"{len(relevant)} arquivos foram adicionados, modificados ou removidos em "
                f"uma única varredura ({window_start} a {window_end}), no limite ou acima "
                f"do limite configurado de {MASS_CHANGE_THRESHOLD}. Um volume alto de "
                "alterações pode vir de atividade comum, como uma atualização de software, "
                "uma restauração de backup ou uma operação em lote — este alerta apenas "
                "sinaliza o volume para revisão, não identifica uma causa."
            ),
            time_window_start_utc=window_start,
            time_window_end_utc=window_end,
            related_change_paths=shown,
        )
    ]


def _rule_integrity_change_near_event(
    changes: list[FileChange], events: list[WindowsEvent], window_start: str, window_end: str
) -> list[Alert]:
    notable_events = [e for e in events if e.event_id in _NOTABLE_EVENT_IDS]
    if not notable_events or not changes:
        return []

    window = timedelta(minutes=CORRELATION_WINDOW_MINUTES)
    correlated_paths: list[str] = []
    correlated_event_ids: set[int] = set()

    for change in changes:
        change_time = _parse_iso(change.detected_at_utc)
        if change_time is None:
            continue
        for event in notable_events:
            event_time = _parse_iso(event.time_created_utc)
            if event_time is None:
                continue
            if abs(change_time - event_time) <= window:
                correlated_paths.append(change.relative_path)
                correlated_event_ids.add(event.event_id)
                break

    if not correlated_paths:
        return []

    shown = tuple(correlated_paths[:MAX_RELATED_ITEMS])
    return [
        Alert(
            rule_name="integrity_change_near_notable_event",
            level=AlertLevel.WARNING,
            reason=(
                f"{len(correlated_paths)} alteração(ões) de arquivo foram detectadas dentro "
                f"de {CORRELATION_WINDOW_MINUTES} minutos de um evento notável do Windows "
                f"(ID {', '.join(str(i) for i in sorted(correlated_event_ids))}) entre "
                f"{window_start} e {window_end}. Proximidade no tempo não é um vínculo "
                "causal — ambos podem ser coincidências não relacionadas — mas revisá-los "
                "juntos pode ajudar a montar uma linha do tempo."
            ),
            time_window_start_utc=window_start,
            time_window_end_utc=window_end,
            related_change_paths=shown,
            related_event_ids=tuple(sorted(correlated_event_ids)),
            limitations="Correlação baseada apenas na proximidade de horário, sem qualquer análise causal.",
        )
    ]


def _extension_of(relative_path: str) -> str:
    match = re.search(r"(\.[^./\\]+)$", relative_path)
    return match.group(1).lower() if match else ""


def _parse_iso(ts: str) -> datetime | None:
    if not ts:
        return None
    value = ts.strip()
    if value.endswith("Z"):
        value = value[:-1] + "+00:00"
    # Windows event XML timestamps carry up to 7 fractional digits (100ns);
    # datetime.fromisoformat only accepts up to 6 (microseconds).
    match = re.match(r"^(.*?\.\d{6})\d*(\+.*)?$", value)
    if match:
        value = match.group(1) + (match.group(2) or "")
    try:
        parsed = datetime.fromisoformat(value)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=UTC)
    return parsed
