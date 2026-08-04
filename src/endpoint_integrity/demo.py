"""Synthetic demo workflow: disposable fixture files for exercising every command
without ever touching real user data.

Everything here operates only inside the directory the caller passes in — this
module has no knowledge of where that directory actually lives on disk and
never reaches outside it.
"""

from __future__ import annotations

import shutil
from pathlib import Path

DEMO_ROOT_DISPLAY_NAME = "Demo (dados sintéticos)"

_INITIAL_FILES: dict[str, str] = {
    "readme.txt": "Este é um diretório de demonstração sintético do Endpoint Integrity Monitor.\n",
    "config/app.ini": "[app]\nnome=demo\nversao=1\n",
    "config/notes.md": "# Notas\nArquivo de exemplo para a demonstração.\n",
    "data/sample.csv": "coluna_a,coluna_b\n1,2\n3,4\n",
}

MODIFIED_FIXTURE = "readme.txt"
_MODIFIED_FIXTURE_APPEND = "\nLinha adicionada para demonstrar detecção de modificação.\n"

ADDED_FIXTURE = "config/new_tool.ps1"
_ADDED_FIXTURE_CONTENT = (
    "# Script de exemplo inofensivo, criado apenas para demonstrar detecção de arquivo adicionado.\n"
    "Write-Output 'demo'\n"
)

DELETED_FIXTURE = "data/sample.csv"


def create_demo_tree(demo_dir: Path) -> None:
    """Write the initial synthetic file set. Intended for an empty demo directory."""
    demo_dir.mkdir(parents=True, exist_ok=True)
    for rel, content in _INITIAL_FILES.items():
        path = demo_dir / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")


def apply_demo_mutations(demo_dir: Path) -> None:
    """Modify, add and delete one fixture file each, to exercise every detection path."""
    with (demo_dir / MODIFIED_FIXTURE).open("a", encoding="utf-8") as handle:
        handle.write(_MODIFIED_FIXTURE_APPEND)

    added_path = demo_dir / ADDED_FIXTURE
    added_path.parent.mkdir(parents=True, exist_ok=True)
    added_path.write_text(_ADDED_FIXTURE_CONTENT, encoding="utf-8")

    deleted_path = demo_dir / DELETED_FIXTURE
    if deleted_path.exists():
        deleted_path.unlink()


def reset_demo_tree(demo_dir: Path) -> None:
    """Remove every generated file inside the demo directory.

    The caller is responsible for obtaining confirmation before calling this —
    it performs the deletion unconditionally once invoked.
    """
    if not demo_dir.exists():
        return
    for entry in demo_dir.iterdir():
        if entry.name == ".gitkeep":
            continue
        if entry.is_dir():
            shutil.rmtree(entry)
        else:
            entry.unlink()
