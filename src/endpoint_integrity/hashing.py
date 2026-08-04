"""Chunked SHA-256 hashing with defensive handling of unstable files."""

from __future__ import annotations

import hashlib
from pathlib import Path

from endpoint_integrity.models import HashResult

CHUNK_SIZE = 1024 * 1024  # 1 MiB — bounds memory use for arbitrarily large files.


def hash_file(path: Path) -> HashResult:
    """Hash a single file in fixed-size chunks.

    Never raises for expected filesystem conditions (missing file, access
    denied, locked file, or the file changing while it is being read).
    Those conditions are reported through ``HashResult.error`` instead, so a
    scan of many files can continue past any single unreadable one.
    """
    try:
        size_before = path.stat().st_size
    except OSError as exc:
        return HashResult(sha256=None, size=None, changed_during_hashing=False, error=_classify(exc))

    digest = hashlib.sha256()
    bytes_read = 0
    try:
        with path.open("rb") as handle:
            while chunk := handle.read(CHUNK_SIZE):
                digest.update(chunk)
                bytes_read += len(chunk)
    except OSError as exc:
        return HashResult(sha256=None, size=None, changed_during_hashing=False, error=_classify(exc))

    try:
        size_after = path.stat().st_size
    except OSError as exc:
        return HashResult(sha256=None, size=None, changed_during_hashing=False, error=_classify(exc))

    if size_after != size_before or bytes_read != size_before:
        return HashResult(sha256=None, size=size_after, changed_during_hashing=True, error=None)

    return HashResult(sha256=digest.hexdigest(), size=size_after, changed_during_hashing=False, error=None)


def _classify(exc: OSError) -> str:
    if isinstance(exc, FileNotFoundError):
        return "not_found"
    if isinstance(exc, PermissionError):
        return "permission_denied"
    # Windows raises OSError(errno=13/32) for locked files depending on the API path.
    if getattr(exc, "winerror", None) in (32, 33):
        return "locked"
    return "unavailable"
