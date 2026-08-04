from __future__ import annotations

import sqlite3
from pathlib import Path

import pytest

from endpoint_integrity import scanner
from endpoint_integrity.models import ChangeType, FileRecord

# --- is_safe_relative_path --------------------------------------------------


@pytest.mark.parametrize(
    "rel",
    ["../outside.txt", "a/../../outside.txt", "/abs/path.txt", "", "..\\outside.txt"],
)
def test_is_safe_relative_path_rejects_traversal_and_absolute(rel: str) -> None:
    assert scanner.is_safe_relative_path(rel) is False


@pytest.mark.parametrize("rel", ["a.txt", "sub/dir/file.txt", "café/notas.md"])
def test_is_safe_relative_path_accepts_normal_relative_paths(rel: str) -> None:
    assert scanner.is_safe_relative_path(rel) is True


# --- walk_and_hash -----------------------------------------------------------


def test_walk_and_hash_finds_nested_files(monitored_dir: Path) -> None:
    (monitored_dir / "a.txt").write_text("a")
    sub = monitored_dir / "sub"
    sub.mkdir()
    (sub / "b.txt").write_text("b")

    result = scanner.walk_and_hash(monitored_dir, scanner.DEFAULT_EXCLUSIONS)

    assert set(result.files) == {"a.txt", "sub/b.txt"}


def test_walk_and_hash_respects_default_exclusions(monitored_dir: Path) -> None:
    (monitored_dir / "keep.txt").write_text("keep")
    (monitored_dir / "ignore.tmp").write_text("ignore")
    (monitored_dir / "Thumbs.db").write_text("ignore")
    cache_dir = monitored_dir / "__pycache__"
    cache_dir.mkdir()
    (cache_dir / "x.pyc").write_text("ignore")

    result = scanner.walk_and_hash(monitored_dir, scanner.DEFAULT_EXCLUSIONS)

    assert set(result.files) == {"keep.txt"}


def test_walk_and_hash_respects_custom_exclusions(monitored_dir: Path) -> None:
    (monitored_dir / "keep.txt").write_text("keep")
    (monitored_dir / "secret.env").write_text("ignore")

    result = scanner.walk_and_hash(monitored_dir, ("*.env",))

    assert set(result.files) == {"keep.txt"}


def test_walk_and_hash_handles_unicode_filenames(monitored_dir: Path) -> None:
    (monitored_dir / "café com leite.txt").write_text("dados", encoding="utf-8")

    result = scanner.walk_and_hash(monitored_dir, scanner.DEFAULT_EXCLUSIONS)

    assert "café com leite.txt" in result.files


def test_walk_and_hash_records_inaccessible_files(monitored_dir: Path, monkeypatch) -> None:
    from endpoint_integrity.models import HashResult

    (monitored_dir / "bad.txt").write_text("data")

    def fake_hash_file(path: Path):
        return HashResult(sha256=None, size=None, changed_during_hashing=False, error="permission_denied")

    monkeypatch.setattr(scanner, "hash_file", fake_hash_file)

    result = scanner.walk_and_hash(monitored_dir, scanner.DEFAULT_EXCLUSIONS)

    assert result.files == {}
    assert result.inaccessible == (("bad.txt", "permission_denied"),)


def test_walk_and_hash_records_changed_during_hashing(monitored_dir: Path, monkeypatch) -> None:
    from endpoint_integrity.models import HashResult

    (monitored_dir / "unstable.txt").write_text("data")

    def fake_hash_file(path: Path):
        return HashResult(sha256=None, size=999, changed_during_hashing=True, error=None)

    monkeypatch.setattr(scanner, "hash_file", fake_hash_file)

    result = scanner.walk_and_hash(monitored_dir, scanner.DEFAULT_EXCLUSIONS)

    assert result.files == {}
    assert result.changed_during_hashing == ("unstable.txt",)


def test_walk_and_hash_skips_symlinks_without_following(monitored_dir: Path) -> None:
    target = monitored_dir / "real.txt"
    target.write_text("real content")
    link = monitored_dir / "link.txt"
    try:
        link.symlink_to(target)
    except OSError:
        pytest.skip("creating symlinks requires elevated privileges or Developer Mode on this machine")

    result = scanner.walk_and_hash(monitored_dir, scanner.DEFAULT_EXCLUSIONS)

    assert "link.txt" in result.skipped_links
    assert "link.txt" not in result.files
    assert "real.txt" in result.files


# --- compare_to_baseline ------------------------------------------------------


def _record(rel: str, sha: str) -> FileRecord:
    return FileRecord(relative_path=rel, size=1, mtime_utc="2026-01-01T00:00:00+00:00", sha256=sha)


def test_compare_to_baseline_detects_added_modified_deleted() -> None:
    baseline = {
        "unchanged.txt": _record("unchanged.txt", "aaa"),
        "modified.txt": _record("modified.txt", "bbb"),
        "deleted.txt": _record("deleted.txt", "ccc"),
    }
    current = scanner.WalkResult(
        files={
            "unchanged.txt": _record("unchanged.txt", "aaa"),
            "modified.txt": _record("modified.txt", "bbb-new"),
            "added.txt": _record("added.txt", "ddd"),
        },
        skipped_links=(),
        inaccessible=(),
        changed_during_hashing=(),
    )

    changes = scanner.compare_to_baseline(baseline, current, "2026-01-02T00:00:00+00:00")
    by_path = {c.relative_path: c for c in changes}

    assert by_path["added.txt"].change_type == ChangeType.ADDED
    assert by_path["modified.txt"].change_type == ChangeType.MODIFIED
    assert by_path["deleted.txt"].change_type == ChangeType.DELETED
    assert "unchanged.txt" not in by_path


def test_compare_to_baseline_surfaces_inaccessible_and_unstable_files() -> None:
    baseline = {"known.txt": _record("known.txt", "aaa")}
    current = scanner.WalkResult(
        files={},
        skipped_links=(),
        inaccessible=(("known.txt", "permission_denied"),),
        changed_during_hashing=("known.txt",),
    )

    changes = scanner.compare_to_baseline(baseline, current, "2026-01-02T00:00:00+00:00")
    types = {c.change_type for c in changes}

    assert ChangeType.INACCESSIBLE in types
    assert all(c.change_type == ChangeType.INACCESSIBLE for c in changes)


# --- create_baseline / run_scan / accept_baseline (integration through storage) ---


def test_create_baseline_and_run_scan_roundtrip(conn: sqlite3.Connection, monitored_dir: Path) -> None:
    (monitored_dir / "a.txt").write_text("original")

    baseline_id, walk = scanner.create_baseline(conn, root=monitored_dir, display_name="Teste")
    assert len(walk.files) == 1

    scan_id, changes = scanner.run_scan(conn, baseline_id)
    assert changes == []

    (monitored_dir / "a.txt").write_text("changed")
    (monitored_dir / "b.txt").write_text("new")

    scan_id_2, changes_2 = scanner.run_scan(conn, baseline_id)
    types = {c.change_type for c in changes_2}
    assert types == {ChangeType.MODIFIED, ChangeType.ADDED}


def test_run_scan_unknown_baseline_raises_value_error(conn: sqlite3.Connection) -> None:
    with pytest.raises(ValueError):
        scanner.run_scan(conn, 9999)


def test_accept_baseline_creates_new_generation_not_patch(conn: sqlite3.Connection, monitored_dir: Path) -> None:
    (monitored_dir / "a.txt").write_text("v1")
    baseline_id, _ = scanner.create_baseline(conn, root=monitored_dir, display_name="Teste")
    scan_id, _ = scanner.run_scan(conn, baseline_id)

    (monitored_dir / "a.txt").write_text("v2")
    (monitored_dir / "b.txt").write_text("added")
    scan_id_2, changes = scanner.run_scan(conn, baseline_id)
    assert len(changes) == 2

    new_baseline_id = scanner.accept_baseline(conn, scan_id_2)

    assert new_baseline_id != baseline_id
    old_files = scanner.storage.get_baseline_files(conn, baseline_id)
    new_files = scanner.storage.get_baseline_files(conn, new_baseline_id)
    assert old_files["a.txt"].sha256 != new_files["a.txt"].sha256
    assert "b.txt" in new_files and "b.txt" not in old_files

    scan_row = scanner.storage.get_scan(conn, scan_id_2)
    assert scan_row["accepted_at_utc"] is not None


def test_accept_baseline_unknown_scan_raises_value_error(conn: sqlite3.Connection) -> None:
    with pytest.raises(ValueError):
        scanner.accept_baseline(conn, 9999)
