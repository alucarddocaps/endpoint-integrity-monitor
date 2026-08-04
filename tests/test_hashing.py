from __future__ import annotations

import hashlib
from pathlib import Path

from endpoint_integrity import hashing


def test_hash_file_matches_reference_digest(tmp_path: Path) -> None:
    path = tmp_path / "file.txt"
    content = b"conteudo de teste para hashing" * 100
    path.write_bytes(content)

    result = hashing.hash_file(path)

    assert result.error is None
    assert result.changed_during_hashing is False
    assert result.sha256 == hashlib.sha256(content).hexdigest()
    assert result.size == len(content)


def test_hash_file_chunks_content_larger_than_chunk_size(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setattr(hashing, "CHUNK_SIZE", 4)
    path = tmp_path / "chunked.bin"
    content = bytes(range(256)) * 3
    path.write_bytes(content)

    result = hashing.hash_file(path)

    assert result.sha256 == hashlib.sha256(content).hexdigest()
    assert result.size == len(content)


def test_hash_file_missing_file_reports_not_found(tmp_path: Path) -> None:
    result = hashing.hash_file(tmp_path / "does-not-exist.txt")

    assert result.sha256 is None
    assert result.size is None
    assert result.error == "not_found"
    assert result.changed_during_hashing is False


def test_hash_file_permission_denied_is_classified(tmp_path: Path, monkeypatch) -> None:
    path = tmp_path / "locked.txt"
    path.write_bytes(b"data")

    real_open = Path.open

    def fake_open(self: Path, *args, **kwargs):
        if self == path:
            raise PermissionError("access is denied")
        return real_open(self, *args, **kwargs)

    monkeypatch.setattr(Path, "open", fake_open)

    result = hashing.hash_file(path)

    assert result.error == "permission_denied"
    assert result.sha256 is None


def test_hash_file_detects_size_change_during_read(tmp_path: Path, monkeypatch) -> None:
    path = tmp_path / "growing.txt"
    path.write_bytes(b"short")

    real_stat = Path.stat
    call_count = {"n": 0}

    class _FakeStat:
        def __init__(self, st_size: int) -> None:
            self.st_size = st_size

    def fake_stat(self: Path, *args, **kwargs):
        if self == path:
            call_count["n"] += 1
            # First stat() (before reading) reports the real size; the second
            # (after reading) reports a different size, simulating the file
            # having grown while it was being hashed.
            return _FakeStat(len(b"short") if call_count["n"] == 1 else len(b"short") + 999)
        return real_stat(self, *args, **kwargs)

    monkeypatch.setattr(Path, "stat", fake_stat)

    result = hashing.hash_file(path)

    assert result.changed_during_hashing is True
    assert result.sha256 is None
    assert result.error is None


def test_classify_locked_windows_error() -> None:
    exc = OSError("locked")
    exc.winerror = 32  # type: ignore[attr-defined]
    assert hashing._classify(exc) == "locked"


def test_classify_unknown_oserror_falls_back_to_unavailable() -> None:
    assert hashing._classify(OSError("weird")) == "unavailable"
