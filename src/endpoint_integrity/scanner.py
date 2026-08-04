"""Baseline creation, filesystem walking and change detection.

Traversal is intentionally conservative: symbolic links and junctions are
never followed, in either direction, so a link can never cause the scanner to
read or hash anything outside the monitored root.
"""

from __future__ import annotations

import fnmatch
import json
import os
import sqlite3
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

from endpoint_integrity import storage
from endpoint_integrity.hashing import hash_file
from endpoint_integrity.models import ChangeType, FileChange, FileRecord, utc_now_iso

DEFAULT_EXCLUSIONS: tuple[str, ...] = (
    "*.tmp",
    "*.log",
    "__pycache__",
    ".git",
    ".venv",
    "venv",
    "*.pyc",
    "*-journal",
    "*.db-journal",
    "Thumbs.db",
)


@dataclass(frozen=True, slots=True)
class WalkResult:
    files: dict[str, FileRecord]
    skipped_links: tuple[str, ...]
    inaccessible: tuple[tuple[str, str], ...]
    changed_during_hashing: tuple[str, ...]


def is_safe_relative_path(rel: str) -> bool:
    """Reject anything that could escape the monitored root when re-joined later."""
    if not rel or rel.startswith(("/", "\\")):
        return False
    candidate = Path(rel)
    if candidate.is_absolute():
        return False
    return ".." not in candidate.parts and "" not in candidate.parts


def _is_excluded(rel_posix: str, name: str, exclusions: tuple[str, ...]) -> bool:
    return any(fnmatch.fnmatch(name, pattern) or fnmatch.fnmatch(rel_posix, pattern) for pattern in exclusions)


def walk_and_hash(root: Path, exclusions: tuple[str, ...]) -> WalkResult:
    root = root.resolve()
    files: dict[str, FileRecord] = {}
    skipped_links: list[str] = []
    inaccessible: list[tuple[str, str]] = []
    changed_during_hashing: list[str] = []

    stack: list[Path] = [root]
    while stack:
        current = stack.pop()
        try:
            entries = list(os.scandir(current))
        except OSError:
            rel = "." if current == root else current.relative_to(root).as_posix()
            inaccessible.append((rel, "permission_denied"))
            continue

        for entry in entries:
            rel = Path(entry.path).relative_to(root).as_posix()
            if not is_safe_relative_path(rel) or _is_excluded(rel, entry.name, exclusions):
                continue

            if entry.is_symlink():
                skipped_links.append(rel)
                continue
            if entry.is_dir(follow_symlinks=False):
                stack.append(Path(entry.path))
                continue
            if not entry.is_file(follow_symlinks=False):
                continue  # Devices, sockets and similar special files are not integrity-relevant.

            result = hash_file(Path(entry.path))
            if result.changed_during_hashing:
                changed_during_hashing.append(rel)
                continue
            if result.error is not None:
                inaccessible.append((rel, result.error))
                continue

            stat_result = entry.stat(follow_symlinks=False)
            mtime_utc = datetime.fromtimestamp(stat_result.st_mtime, tz=UTC).isoformat()
            files[rel] = FileRecord(
                relative_path=rel, size=result.size or 0, mtime_utc=mtime_utc, sha256=result.sha256 or ""
            )

    return WalkResult(
        files=files,
        skipped_links=tuple(skipped_links),
        inaccessible=tuple(inaccessible),
        changed_during_hashing=tuple(changed_during_hashing),
    )


def compare_to_baseline(baseline_files: dict[str, FileRecord], current: WalkResult, now_utc: str) -> list[FileChange]:
    changes: list[FileChange] = []
    baseline_paths = set(baseline_files)
    current_paths = set(current.files)
    # A path missing from current.files because it was inaccessible or changed
    # mid-hash is not actually deleted — it is reported separately below.
    # Without this exclusion it would be double-reported as both deleted and
    # inaccessible, falsely claiming a still-present, unreadable file is gone.
    unresolved_paths = {rel for rel, _ in current.inaccessible} | set(current.changed_during_hashing)

    for rel in sorted(current_paths - baseline_paths):
        rec = current.files[rel]
        changes.append(FileChange(rel, ChangeType.ADDED, None, rec.sha256, now_utc))

    for rel in sorted(baseline_paths - current_paths - unresolved_paths):
        old = baseline_files[rel]
        changes.append(FileChange(rel, ChangeType.DELETED, old.sha256, None, now_utc))

    for rel in sorted(baseline_paths & current_paths):
        old, new = baseline_files[rel], current.files[rel]
        if old.sha256 != new.sha256:
            changes.append(FileChange(rel, ChangeType.MODIFIED, old.sha256, new.sha256, now_utc))

    for rel, error in current.inaccessible:
        old_hash = baseline_files[rel].sha256 if rel in baseline_files else None
        changes.append(FileChange(rel, ChangeType.INACCESSIBLE, old_hash, None, now_utc, detail=error))

    for rel in current.changed_during_hashing:
        old_hash = baseline_files[rel].sha256 if rel in baseline_files else None
        changes.append(
            FileChange(rel, ChangeType.INACCESSIBLE, old_hash, None, now_utc, detail="changed_during_hashing")
        )

    return changes


def create_baseline(
    conn: sqlite3.Connection,
    *,
    root: Path,
    display_name: str,
    exclusions: tuple[str, ...] | None = None,
) -> tuple[int, WalkResult]:
    exclusions = exclusions or DEFAULT_EXCLUSIONS
    root = root.resolve()
    now = utc_now_iso()

    monitored_root_id = storage.get_or_create_monitored_root(
        conn, display_name=display_name, root_path=str(root), now_utc=now
    )
    walk = walk_and_hash(root, exclusions)
    baseline_id = storage.insert_baseline(
        conn,
        monitored_root_id=monitored_root_id,
        now_utc=now,
        exclusions=list(exclusions),
        files=walk.files.values(),
    )
    storage.insert_audit_event(
        conn,
        event_type="baseline_created",
        detail=f"baseline_id={baseline_id} root={display_name} files={len(walk.files)}",
        now_utc=now,
    )
    return baseline_id, walk


def run_scan(conn: sqlite3.Connection, baseline_id: int) -> tuple[int, list[FileChange]]:
    root_row = storage.get_baseline_root(conn, baseline_id)
    if root_row is None:
        raise ValueError(f"baseline {baseline_id} not found")

    root = Path(root_row["root_path"])
    exclusions = tuple(json.loads(root_row["exclusions_json"]))
    baseline_files = storage.get_baseline_files(conn, baseline_id)

    started = utc_now_iso()
    scan_id = storage.insert_scan(conn, baseline_id=baseline_id, started_at_utc=started)

    walk = walk_and_hash(root, exclusions)
    finished = utc_now_iso()
    changes = compare_to_baseline(baseline_files, walk, finished)
    storage.insert_changes(conn, scan_id, changes)
    storage.finish_scan(conn, scan_id, finished_at_utc=finished)

    return scan_id, changes


def accept_baseline(conn: sqlite3.Connection, scan_id: int) -> int:
    """Create a new baseline generation from the current on-disk state.

    This does not assert that any file is safe — only that the operator has
    reviewed the scan and wants future scans compared against what exists now.
    """
    scan = storage.get_scan(conn, scan_id)
    if scan is None:
        raise ValueError(f"scan {scan_id} not found")

    old_baseline_id = scan["baseline_id"]
    root_row = storage.get_baseline_root(conn, old_baseline_id)
    root = Path(root_row["root_path"])
    exclusions = tuple(json.loads(root_row["exclusions_json"]))

    walk = walk_and_hash(root, exclusions)
    now = utc_now_iso()
    new_baseline_id = storage.insert_baseline(
        conn,
        monitored_root_id=root_row["id"],
        now_utc=now,
        exclusions=list(exclusions),
        files=walk.files.values(),
        derived_from_scan_id=scan_id,
    )
    storage.mark_scan_accepted(conn, scan_id, accepted_at_utc=now)
    storage.insert_audit_event(
        conn,
        event_type="baseline_accepted",
        detail=(
            f"scan_id={scan_id} old_baseline_id={old_baseline_id} "
            f"new_baseline_id={new_baseline_id} files={len(walk.files)}"
        ),
        now_utc=now,
    )
    return new_baseline_id
