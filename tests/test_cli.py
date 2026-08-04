from __future__ import annotations

from pathlib import Path

import pytest

from endpoint_integrity import cli, events
from endpoint_integrity.events import LogCollectionResult


def _no_events(hours: int) -> list[LogCollectionResult]:
    return [LogCollectionResult(log_name=log, status="no_events", events=()) for log in events.ALLOWED_LOGS]


@pytest.fixture(autouse=True)
def _stub_event_collection(monkeypatch):
    """Every CLI test runs without touching real Windows event logs or subprocess."""
    monkeypatch.setattr(events, "collect_recent_events", _no_events)


def test_help_exits_zero(capsys) -> None:
    with pytest.raises(SystemExit) as exc_info:
        cli.main(["--help"])
    assert exc_info.value.code == 0


def test_missing_command_exits_nonzero() -> None:
    with pytest.raises(SystemExit) as exc_info:
        cli.main([])
    assert exc_info.value.code != 0


def test_invalid_report_format_exits_with_usage_error() -> None:
    with pytest.raises(SystemExit) as exc_info:
        cli.main(["report", "--scan-id", "1", "--format", "yaml"])
    assert exc_info.value.code == 2


def test_init_db_creates_database_file(tmp_path: Path, capsys) -> None:
    db_path = tmp_path / "sub" / "integrity.db"
    rc = cli.main(["--db", str(db_path), "init-db"])
    assert rc == 0
    assert db_path.exists()
    assert "Banco de dados inicializado" in capsys.readouterr().out


def test_full_demo_scan_report_workflow(tmp_path: Path, capsys) -> None:
    db_path = tmp_path / "integrity.db"
    demo_dir = tmp_path / "demo"

    rc = cli.main(["--db", str(db_path), "demo", "create", "--demo-dir", str(demo_dir)])
    assert rc == 0
    out = capsys.readouterr().out
    assert "Baseline #1" in out

    rc = cli.main(["--db", str(db_path), "demo", "mutate", "--demo-dir", str(demo_dir)])
    assert rc == 0
    capsys.readouterr()

    rc = cli.main(["--db", str(db_path), "scan", "--baseline-id", "1"])
    assert rc == 0
    scan_out = capsys.readouterr().out
    assert "Adicionados=1" in scan_out
    assert "Modificados=1" in scan_out
    assert "Removidos=1" in scan_out

    report_path = tmp_path / "scan-1.html"
    rc = cli.main(["--db", str(db_path), "report", "--scan-id", "1", "--format", "html", "--out", str(report_path)])
    assert rc == 0
    assert report_path.exists()
    content = report_path.read_text(encoding="utf-8")
    assert "<html" in content
    assert str(demo_dir) not in content  # absolute filesystem path must never leak into the report


def test_report_unknown_scan_id_exits_1_with_friendly_error(tmp_path: Path, capsys) -> None:
    db_path = tmp_path / "integrity.db"
    cli.main(["--db", str(db_path), "init-db"])
    capsys.readouterr()

    rc = cli.main(["--db", str(db_path), "report", "--scan-id", "9999"])

    assert rc == 1
    err = capsys.readouterr().err
    assert "Erro" in err


def test_baseline_accept_requires_confirmation_unless_yes(tmp_path: Path, monkeypatch, capsys) -> None:
    db_path = tmp_path / "integrity.db"
    demo_dir = tmp_path / "demo"
    cli.main(["--db", str(db_path), "demo", "create", "--demo-dir", str(demo_dir)])
    cli.main(["--db", str(db_path), "scan", "--baseline-id", "1"])
    capsys.readouterr()

    monkeypatch.setattr("builtins.input", lambda *_: "n")
    rc = cli.main(["--db", str(db_path), "baseline", "accept", "--scan-id", "1"])

    assert rc == 1
    assert "Cancelado" in capsys.readouterr().out

    # baseline show should still list only the original baseline — nothing was created.
    capsys.readouterr()
    cli.main(["--db", str(db_path), "baseline", "show"])
    assert capsys.readouterr().out.count("#") == 1


def test_baseline_accept_with_yes_flag_skips_confirmation(tmp_path: Path, capsys) -> None:
    db_path = tmp_path / "integrity.db"
    demo_dir = tmp_path / "demo"
    cli.main(["--db", str(db_path), "demo", "create", "--demo-dir", str(demo_dir)])
    cli.main(["--db", str(db_path), "scan", "--baseline-id", "1"])
    capsys.readouterr()

    rc = cli.main(["--db", str(db_path), "baseline", "accept", "--scan-id", "1", "--yes"])

    assert rc == 0
    assert "Nova baseline #2" in capsys.readouterr().out


def test_demo_reset_requires_confirmation_unless_yes(tmp_path: Path, monkeypatch, capsys) -> None:
    db_path = tmp_path / "integrity.db"
    demo_dir = tmp_path / "demo"
    cli.main(["--db", str(db_path), "demo", "create", "--demo-dir", str(demo_dir)])
    capsys.readouterr()

    monkeypatch.setattr("builtins.input", lambda *_: "n")
    rc = cli.main(["--db", str(db_path), "demo", "reset", "--demo-dir", str(demo_dir)])

    assert rc == 1
    assert (demo_dir / "readme.txt").exists()  # declined reset must not delete anything


def test_demo_reset_with_yes_flag_clears_directory(tmp_path: Path, capsys) -> None:
    db_path = tmp_path / "integrity.db"
    demo_dir = tmp_path / "demo"
    cli.main(["--db", str(db_path), "demo", "create", "--demo-dir", str(demo_dir)])
    capsys.readouterr()

    rc = cli.main(["--db", str(db_path), "demo", "reset", "--demo-dir", str(demo_dir), "--yes"])

    assert rc == 0
    assert not (demo_dir / "readme.txt").exists()


def test_events_command_reports_status_per_log(tmp_path: Path, capsys) -> None:
    db_path = tmp_path / "integrity.db"
    cli.main(["--db", str(db_path), "init-db"])
    capsys.readouterr()

    rc = cli.main(["--db", str(db_path), "events", "--hours", "24"])

    assert rc == 0
    out = capsys.readouterr().out
    for log in events.ALLOWED_LOGS:
        assert log in out


def test_security_check_reports_every_allowed_log(tmp_path: Path, capsys) -> None:
    db_path = tmp_path / "integrity.db"
    cli.main(["--db", str(db_path), "init-db"])
    capsys.readouterr()

    rc = cli.main(["--db", str(db_path), "security-check"])

    assert rc == 0
    out = capsys.readouterr().out
    for log in events.ALLOWED_LOGS:
        assert log in out


def test_baseline_create_with_custom_exclusions(tmp_path: Path, capsys) -> None:
    db_path = tmp_path / "integrity.db"
    root_dir = tmp_path / "custom-root"
    root_dir.mkdir()
    (root_dir / "keep.txt").write_text("data")
    (root_dir / "skip.secret").write_text("data")
    capsys.readouterr()

    rc = cli.main(
        ["--db", str(db_path), "baseline", "create", "--path", str(root_dir), "--name", "Raiz Custom",
         "--exclude", "*.secret"]
    )

    assert rc == 0
    out = capsys.readouterr().out
    assert "Arquivos indexados: 1" in out
