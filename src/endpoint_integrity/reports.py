"""Report rendering: terminal, JSON and self-contained HTML.

Reports are built only from ``ScanSummary``, ``FileChange``, ``Alert`` and
``WindowsEvent`` — none of which ever carry an absolute filesystem path,
username, hostname, IP address, MAC address, environment variable or
credential. ``ScanSummary.monitored_root_display_name`` is the operator-
chosen label given at ``baseline create`` time, not the real path, and every
change is stored and shown as a path relative to the monitored root. The
HTML report is a single self-contained file: no external stylesheets,
scripts, fonts or network requests, and every dynamic value is passed
through :func:`html.escape` before being written into the page.
"""

from __future__ import annotations

import html
import json
import sqlite3
from dataclasses import dataclass

from endpoint_integrity import storage
from endpoint_integrity.models import Alert, AlertLevel, FileChange, ScanSummary, WindowsEvent, utc_now_iso

_LEVEL_ORDER = {AlertLevel.ATTENTION_REQUIRED: 0, AlertLevel.WARNING: 1, AlertLevel.INFORMATION: 2}
_LEVEL_LABEL_PT = {
    AlertLevel.ATTENTION_REQUIRED: "Atenção necessária",
    AlertLevel.WARNING: "Aviso",
    AlertLevel.INFORMATION: "Informação",
}


@dataclass(frozen=True, slots=True)
class ReportData:
    summary: ScanSummary
    changes: list[FileChange]
    alerts: list[Alert]
    events: list[WindowsEvent]
    generated_at_utc: str


def build_report_data(conn: sqlite3.Connection, scan_id: int) -> ReportData:
    summary = storage.get_scan_summary(conn, scan_id)
    if summary is None:
        raise ValueError(f"scan {scan_id} not found")
    changes = storage.get_changes_for_scan(conn, scan_id)
    alerts = sorted(storage.get_alerts_for_scan(conn, scan_id), key=lambda a: _LEVEL_ORDER[a.level])
    events = storage.get_recent_windows_events(conn, since_utc=summary.started_at_utc)
    return ReportData(summary=summary, changes=changes, alerts=alerts, events=events, generated_at_utc=utc_now_iso())


def render_terminal(data: ReportData) -> str:
    s = data.summary
    lines = [
        "=== Endpoint Integrity Monitor — relatório de varredura ===",
        f"Scan #{s.scan_id}  |  Baseline #{s.baseline_id}  |  Raiz monitorada: {s.monitored_root_display_name}",
        f"Iniciado em (UTC):   {s.started_at_utc}",
        f"Concluído em (UTC):  {s.finished_at_utc or '-'}",
        f"Baseline aceita em:  {s.accepted_at_utc or '-'}",
        f"Relatório gerado em: {data.generated_at_utc}",
        "",
        "-- Resumo --",
        f"Adicionados:   {s.added}",
        f"Modificados:   {s.modified}",
        f"Removidos:     {s.deleted}",
        f"Inacessíveis:  {s.inaccessible}",
        "",
        f"-- Alertas ({len(data.alerts)}) --",
    ]
    if not data.alerts:
        lines.append("Nenhum alerta gerado por esta varredura.")
    for alert in data.alerts:
        lines.append(f"[{_LEVEL_LABEL_PT[alert.level]}] {alert.rule_name}")
        lines.append(f"  {alert.reason}")
        if alert.related_change_paths:
            lines.append(f"  Arquivos relacionados: {', '.join(alert.related_change_paths)}")
        if alert.related_event_ids:
            lines.append(f"  Eventos relacionados (ID): {', '.join(str(i) for i in alert.related_event_ids)}")
        if alert.limitations:
            lines.append(f"  Limitação: {alert.limitations}")
        lines.append("")

    lines.append(f"-- Alterações de arquivos ({len(data.changes)}) --")
    if not data.changes:
        lines.append("Nenhuma alteração detectada.")
    for change in data.changes:
        detail = f" ({change.detail})" if change.detail else ""
        lines.append(f"[{change.change_type.value}] {change.relative_path}{detail}")

    lines.append("")
    lines.append(f"-- Eventos do Windows no período do scan ({len(data.events)}) --")
    if not data.events:
        lines.append("Nenhum evento coletado, ou coleta indisponível para os logs configurados.")
    for event in data.events:
        lines.append(
            f"[{event.log_name} #{event.event_id}] {event.time_created_utc} — {event.summary} "
            f"(nível: {event.level}, provedor: {event.provider})"
        )

    return "\n".join(lines) + "\n"


def render_json(data: ReportData) -> str:
    payload = {
        "generated_at_utc": data.generated_at_utc,
        "scan": {
            "scan_id": data.summary.scan_id,
            "baseline_id": data.summary.baseline_id,
            "monitored_root_display_name": data.summary.monitored_root_display_name,
            "started_at_utc": data.summary.started_at_utc,
            "finished_at_utc": data.summary.finished_at_utc,
            "accepted_at_utc": data.summary.accepted_at_utc,
            "added": data.summary.added,
            "modified": data.summary.modified,
            "deleted": data.summary.deleted,
            "inaccessible": data.summary.inaccessible,
        },
        "alerts": [
            {
                "rule_name": a.rule_name,
                "level": a.level.value,
                "reason": a.reason,
                "time_window_start_utc": a.time_window_start_utc,
                "time_window_end_utc": a.time_window_end_utc,
                "related_change_paths": list(a.related_change_paths),
                "related_event_ids": list(a.related_event_ids),
                "limitations": a.limitations,
            }
            for a in data.alerts
        ],
        "changes": [
            {
                "relative_path": c.relative_path,
                "change_type": c.change_type.value,
                "old_sha256": c.old_sha256,
                "new_sha256": c.new_sha256,
                "detected_at_utc": c.detected_at_utc,
                "detail": c.detail,
            }
            for c in data.changes
        ],
        "windows_events": [
            {
                "log_name": e.log_name,
                "event_id": e.event_id,
                "time_created_utc": e.time_created_utc,
                "provider": e.provider,
                "level": e.level,
                "summary": e.summary,
            }
            for e in data.events
        ],
    }
    return json.dumps(payload, indent=2, ensure_ascii=False)


def _e(value: object) -> str:
    return html.escape(str(value), quote=True)


def render_html(data: ReportData) -> str:
    s = data.summary
    alert_rows = "".join(
        f"<tr class='level-{_e(a.level.value)}'>"
        f"<td>{_e(_LEVEL_LABEL_PT[a.level])}</td><td>{_e(a.rule_name)}</td><td>{_e(a.reason)}</td>"
        f"<td>{_e(', '.join(a.related_change_paths) or '-')}</td>"
        f"<td>{_e(', '.join(str(i) for i in a.related_event_ids) or '-')}</td>"
        f"<td>{_e(a.limitations or '-')}</td></tr>"
        for a in data.alerts
    ) or "<tr><td colspan='6'>Nenhum alerta gerado por esta varredura.</td></tr>"

    change_rows = "".join(
        f"<tr><td>{_e(c.change_type.value)}</td><td>{_e(c.relative_path)}</td>"
        f"<td>{_e(c.old_sha256 or '-')}</td><td>{_e(c.new_sha256 or '-')}</td>"
        f"<td>{_e(c.detected_at_utc)}</td><td>{_e(c.detail or '-')}</td></tr>"
        for c in data.changes
    ) or "<tr><td colspan='6'>Nenhuma alteração detectada.</td></tr>"

    event_rows = "".join(
        f"<tr><td>{_e(e.log_name)}</td><td>{_e(e.event_id)}</td><td>{_e(e.time_created_utc)}</td>"
        f"<td>{_e(e.level)}</td><td>{_e(e.provider)}</td><td>{_e(e.summary)}</td></tr>"
        for e in data.events
    ) or "<tr><td colspan='6'>Nenhum evento coletado, ou coleta indisponível para os logs configurados.</td></tr>"

    return f"""<!doctype html>
<html lang="pt-BR">
<head>
<meta charset="utf-8">
<title>Relatório de varredura — Scan #{_e(s.scan_id)}</title>
<style>
  body {{ font-family: -apple-system, Segoe UI, Arial, sans-serif; margin: 2rem; color: #1a1a1a; background: #fff; }}
  h1 {{ font-size: 1.4rem; }}
  table {{ border-collapse: collapse; width: 100%; margin-bottom: 2rem; font-size: 0.9rem; }}
  th, td {{ border: 1px solid #ccc; padding: 0.4rem 0.6rem; text-align: left; vertical-align: top; }}
  th {{ background: #f0f0f0; }}
  .meta {{ margin-bottom: 1.5rem; }}
  .level-attention_required {{ background: #fde2e2; }}
  .level-warning {{ background: #fdf3d1; }}
  .level-information {{ background: #e6f0fb; }}
</style>
</head>
<body>
<h1>Endpoint Integrity Monitor — Relatório de varredura</h1>
<div class="meta">
<p><strong>Scan:</strong> #{_e(s.scan_id)} &nbsp; <strong>Baseline:</strong> #{_e(s.baseline_id)}
&nbsp; <strong>Raiz monitorada:</strong> {_e(s.monitored_root_display_name)}</p>
<p><strong>Iniciado (UTC):</strong> {_e(s.started_at_utc)} &nbsp;
<strong>Concluído (UTC):</strong> {_e(s.finished_at_utc or '-')} &nbsp;
<strong>Baseline aceita em:</strong> {_e(s.accepted_at_utc or '-')}</p>
<p><strong>Resumo:</strong> {_e(s.added)} adicionados, {_e(s.modified)} modificados,
{_e(s.deleted)} removidos, {_e(s.inaccessible)} inacessíveis</p>
<p><strong>Relatório gerado em (UTC):</strong> {_e(data.generated_at_utc)}</p>
</div>

<h2>Alertas ({_e(len(data.alerts))})</h2>
<table>
<thead><tr><th>Nível</th><th>Regra</th><th>Motivo</th><th>Arquivos relacionados</th>
<th>Eventos relacionados</th><th>Limitação</th></tr></thead>
<tbody>{alert_rows}</tbody>
</table>

<h2>Alterações de arquivos ({_e(len(data.changes))})</h2>
<table>
<thead><tr><th>Tipo</th><th>Caminho relativo</th><th>SHA-256 anterior</th><th>SHA-256 novo</th>
<th>Detectado em (UTC)</th><th>Detalhe</th></tr></thead>
<tbody>{change_rows}</tbody>
</table>

<h2>Eventos do Windows no período do scan ({_e(len(data.events))})</h2>
<table>
<thead><tr><th>Log</th><th>ID</th><th>Criado em (UTC)</th><th>Nível</th><th>Provedor</th><th>Resumo</th></tr></thead>
<tbody>{event_rows}</tbody>
</table>
</body>
</html>
"""
