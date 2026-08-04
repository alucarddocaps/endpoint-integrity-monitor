"""Command-line interface for the Endpoint Integrity Monitor.

Every command is a thin wrapper around the ``scanner`` / ``events`` /
``detections`` / ``reports`` / ``demo`` modules — argument parsing and
printing live here, everything else lives in the module that owns it.
"""

from __future__ import annotations

import sys
from argparse import ArgumentParser, Namespace
from pathlib import Path
from sqlite3 import Connection

from endpoint_integrity import demo as demo_mod
from endpoint_integrity import detections, events, reports, scanner, storage
from endpoint_integrity.models import utc_now_iso

DEFAULT_DB_PATH = Path("data/integrity.db")
DEFAULT_DEMO_DIR = Path("demo")
DEFAULT_REPORTS_DIR = Path("reports")

_YES_ANSWERS = {"s", "sim", "y", "yes"}


def build_parser() -> ArgumentParser:
    parser = ArgumentParser(
        prog="endpoint-integrity",
        description=(
            "Monitor local de integridade de arquivos, com baseline SHA-256, "
            "análise de eventos do Windows e alertas defensivos transparentes."
        ),
    )
    parser.add_argument("--db", type=Path, default=DEFAULT_DB_PATH, help="Caminho do banco SQLite.")
    sub = parser.add_subparsers(dest="command", required=True)

    sub.add_parser("init-db", help="Cria o banco de dados e as tabelas, se ainda não existirem.")

    demo_parser = sub.add_parser("demo", help="Cria, altera ou remove os dados sintéticos de demonstração.")
    demo_sub = demo_parser.add_subparsers(dest="demo_command", required=True)

    demo_create = demo_sub.add_parser("create", help="Cria o diretório de demonstração e a baseline inicial.")
    demo_create.add_argument("--demo-dir", type=Path, default=DEFAULT_DEMO_DIR)

    demo_mutate = demo_sub.add_parser(
        "mutate", help="Modifica, adiciona e remove um arquivo sintético, para demonstrar a detecção."
    )
    demo_mutate.add_argument("--demo-dir", type=Path, default=DEFAULT_DEMO_DIR)

    demo_reset = demo_sub.add_parser("reset", help="Remove todos os arquivos gerados na demonstração.")
    demo_reset.add_argument("--demo-dir", type=Path, default=DEFAULT_DEMO_DIR)
    demo_reset.add_argument("--yes", action="store_true", help="Confirma a remoção sem perguntar.")

    baseline_parser = sub.add_parser("baseline", help="Gerencia baselines de integridade.")
    baseline_sub = baseline_parser.add_subparsers(dest="baseline_command", required=True)

    baseline_create = baseline_sub.add_parser("create", help="Cria uma nova baseline a partir de um diretório.")
    baseline_create.add_argument("--path", type=Path, required=True, help="Diretório raiz a ser monitorado.")
    baseline_create.add_argument("--name", required=True, help="Nome de exibição para a raiz monitorada.")
    baseline_create.add_argument(
        "--exclude",
        action="append",
        default=[],
        help="Padrão glob a excluir (pode repetir). Substitui a lista padrão de exclusões quando usado.",
    )

    baseline_show = baseline_sub.add_parser("show", help="Lista baselines ou mostra os detalhes de uma.")
    baseline_show.add_argument("--baseline-id", type=int, default=None)

    baseline_accept = baseline_sub.add_parser(
        "accept", help="Aceita o estado atual de um scan como uma nova geração de baseline."
    )
    baseline_accept.add_argument("--scan-id", type=int, required=True)
    baseline_accept.add_argument("--yes", action="store_true", help="Confirma sem perguntar.")

    scan_parser = sub.add_parser("scan", help="Executa uma varredura, compara com a baseline e avalia os alertas.")
    scan_parser.add_argument("--baseline-id", type=int, required=True)
    scan_parser.add_argument(
        "--hours", type=int, default=24, help="Janela, em horas, para coletar eventos do Windows correlacionados."
    )

    events_parser = sub.add_parser("events", help="Coleta eventos recentes do Windows (somente leitura).")
    events_parser.add_argument("--hours", type=int, default=24)

    report_parser = sub.add_parser("report", help="Gera um relatório de um scan já executado.")
    report_parser.add_argument("--scan-id", type=int, required=True)
    report_parser.add_argument("--format", choices=("terminal", "json", "html"), default="terminal")
    report_parser.add_argument(
        "--out", type=Path, default=None, help="Arquivo de saída (padrão: reports/scan-<id>.<extensão>)."
    )

    sub.add_parser("security-check", help="Verifica quais logs de eventos do Windows estão acessíveis nesta máquina.")

    return parser


def cmd_demo_create(conn: Connection, args: Namespace) -> int:
    demo_mod.create_demo_tree(args.demo_dir)
    baseline_id, walk = scanner.create_baseline(conn, root=args.demo_dir, display_name=demo_mod.DEMO_ROOT_DISPLAY_NAME)
    print(f"Diretório de demonstração criado em: {args.demo_dir}")
    print(f"Baseline #{baseline_id} criada com {len(walk.files)} arquivo(s).")
    print("Próximo passo: 'demo mutate' e depois 'scan --baseline-id " + str(baseline_id) + "'.")
    return 0


def cmd_demo_mutate(conn: Connection, args: Namespace) -> int:
    demo_mod.apply_demo_mutations(args.demo_dir)
    print("Alterações sintéticas aplicadas: 1 arquivo modificado, 1 adicionado, 1 removido.")
    print("Rode 'baseline show' para encontrar o ID da baseline e depois 'scan --baseline-id <ID>'.")
    return 0


def cmd_demo_reset(conn: Connection, args: Namespace) -> int:
    if not args.yes and not _confirm(f"Remover todos os arquivos em '{args.demo_dir}'?"):
        print("Cancelado.")
        return 1
    demo_mod.reset_demo_tree(args.demo_dir)
    print(f"Diretório de demonstração '{args.demo_dir}' foi limpo.")
    return 0


def cmd_baseline_create(conn: Connection, args: Namespace) -> int:
    exclusions = tuple(args.exclude) if args.exclude else None
    baseline_id, walk = scanner.create_baseline(conn, root=args.path, display_name=args.name, exclusions=exclusions)
    print(f"Baseline #{baseline_id} criada para '{args.name}'.")
    print(f"Arquivos indexados: {len(walk.files)}")
    if walk.skipped_links:
        print(f"Links simbólicos/junctions ignorados: {len(walk.skipped_links)}")
    if walk.inaccessible:
        print(f"Itens inacessíveis: {len(walk.inaccessible)}")
    return 0


def cmd_baseline_show(conn: Connection, args: Namespace) -> int:
    if args.baseline_id is None:
        rows = storage.list_baselines(conn)
        if not rows:
            print("Nenhuma baseline encontrada.")
            return 0
        for row in rows:
            print(
                f"#{row['id']}  {row['display_name']}  criada em {row['created_at_utc']}  "
                f"arquivos={row['file_count']}"
            )
        return 0

    root = storage.get_baseline_root(conn, args.baseline_id)
    if root is None:
        print(f"Baseline #{args.baseline_id} não encontrada.", file=sys.stderr)
        return 1
    files = storage.get_baseline_files(conn, args.baseline_id)
    print(f"Baseline #{args.baseline_id}  |  Raiz: {root['display_name']}  |  Arquivos: {len(files)}")
    for rel in sorted(files):
        print(f"  {rel}")
    return 0


def cmd_baseline_accept(conn: Connection, args: Namespace) -> int:
    if not args.yes and not _confirm(f"Aceitar o estado atual do scan #{args.scan_id} como nova baseline?"):
        print("Cancelado.")
        return 1
    new_baseline_id = scanner.accept_baseline(conn, args.scan_id)
    print(f"Nova baseline #{new_baseline_id} criada a partir do scan #{args.scan_id}.")
    return 0


def cmd_scan(conn: Connection, args: Namespace) -> int:
    scan_id, changes = scanner.run_scan(conn, args.baseline_id)
    summary = storage.get_scan_summary(conn, scan_id)
    if summary is None:
        raise ValueError(f"scan {scan_id} not found immediately after being created")

    log_results = events.collect_recent_events(args.hours)
    collected_events = [e for r in log_results for e in r.events]
    storage.insert_windows_events(conn, collected_events, collected_at_utc=utc_now_iso())

    window_end = summary.finished_at_utc or utc_now_iso()
    alerts = detections.evaluate_rules(
        changes=changes, log_results=log_results, window_start_utc=summary.started_at_utc, window_end_utc=window_end
    )
    storage.insert_alerts(conn, scan_id, alerts, now_utc=utc_now_iso())

    print(
        f"Scan #{scan_id} concluído. Adicionados={summary.added} Modificados={summary.modified} "
        f"Removidos={summary.deleted} Inacessíveis={summary.inaccessible} Alertas={len(alerts)}"
    )
    for r in log_results:
        detail = f" ({r.detail})" if r.detail else ""
        print(f"  Log '{r.log_name}': status={r.status}{detail}")
    return 0


def cmd_events(conn: Connection, args: Namespace) -> int:
    results = events.collect_recent_events(args.hours)
    collected = [e for r in results for e in r.events]
    storage.insert_windows_events(conn, collected, collected_at_utc=utc_now_iso())
    for r in results:
        detail = f" — {r.detail}" if r.detail else ""
        print(f"{r.log_name}: status={r.status}, eventos={len(r.events)}{detail}")
    return 0


def cmd_report(conn: Connection, args: Namespace) -> int:
    data = reports.build_report_data(conn, args.scan_id)
    renderers = {"terminal": reports.render_terminal, "json": reports.render_json, "html": reports.render_html}
    content = renderers[args.format](data)

    if args.format == "terminal" and args.out is None:
        print(content)
        return 0

    ext = {"terminal": "txt", "json": "json", "html": "html"}[args.format]
    out_path = args.out or (DEFAULT_REPORTS_DIR / f"scan-{args.scan_id}.{ext}")
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(content, encoding="utf-8")
    storage.insert_report(conn, scan_id=args.scan_id, fmt=args.format, path=str(out_path), now_utc=utc_now_iso())
    print(f"Relatório salvo em: {out_path}")
    return 0


def cmd_security_check(conn: Connection, args: Namespace) -> int:
    results = events.collect_recent_events(hours=1)
    print("Verificação de acesso aos logs de eventos do Windows:")
    for r in results:
        detail = f" — {r.detail}" if r.detail else ""
        print(f"  {r.log_name}: {r.status}{detail}")
    return 0


def _confirm(prompt: str) -> bool:
    answer = input(f"{prompt} [s/N] ")
    return answer.strip().lower() in _YES_ANSWERS


def _dispatch(conn: Connection, args: Namespace) -> int:
    if args.command == "demo":
        if args.demo_command == "create":
            return cmd_demo_create(conn, args)
        if args.demo_command == "mutate":
            return cmd_demo_mutate(conn, args)
        return cmd_demo_reset(conn, args)
    if args.command == "baseline":
        if args.baseline_command == "create":
            return cmd_baseline_create(conn, args)
        if args.baseline_command == "show":
            return cmd_baseline_show(conn, args)
        return cmd_baseline_accept(conn, args)
    if args.command == "scan":
        return cmd_scan(conn, args)
    if args.command == "events":
        return cmd_events(conn, args)
    if args.command == "report":
        return cmd_report(conn, args)
    if args.command == "security-check":
        return cmd_security_check(conn, args)
    raise AssertionError(f"unhandled command: {args.command}")


def main(argv: list[str] | None = None) -> int:
    # Force UTF-8 on stdout/stderr: Windows consoles often default to a
    # legacy codepage that garbles the accented Portuguese text this CLI
    # prints. reconfigure() is a no-op failure risk only on non-TextIOWrapper
    # streams (e.g. when stdout is replaced in tests), so guard it.
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if reconfigure is not None:
            reconfigure(encoding="utf-8")

    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "init-db":
        args.db.parent.mkdir(parents=True, exist_ok=True)
        conn = storage.connect(args.db)
        try:
            storage.init_db(conn)
        finally:
            conn.close()
        print(f"Banco de dados inicializado em: {args.db}")
        return 0

    args.db.parent.mkdir(parents=True, exist_ok=True)
    conn = storage.connect(args.db)
    try:
        storage.init_db(conn)  # idempotent: guarantees the schema exists before any command runs
        return _dispatch(conn, args)
    except ValueError as exc:
        print(f"Erro: {exc}", file=sys.stderr)
        return 1
    finally:
        conn.close()
