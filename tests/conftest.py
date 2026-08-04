from __future__ import annotations

import sqlite3
from pathlib import Path

import pytest

from endpoint_integrity import storage


@pytest.fixture
def conn(tmp_path: Path) -> sqlite3.Connection:
    connection = storage.connect(tmp_path / "test.db")
    storage.init_db(connection)
    yield connection
    connection.close()


@pytest.fixture
def monitored_dir(tmp_path: Path) -> Path:
    root = tmp_path / "monitored"
    root.mkdir()
    return root
