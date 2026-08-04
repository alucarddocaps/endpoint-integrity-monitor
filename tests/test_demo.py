from __future__ import annotations

from pathlib import Path

from endpoint_integrity import demo


def test_create_demo_tree_writes_expected_files(tmp_path: Path) -> None:
    demo_dir = tmp_path / "demo"
    demo.create_demo_tree(demo_dir)

    for rel in demo._INITIAL_FILES:
        assert (demo_dir / rel).exists()


def test_apply_demo_mutations_modifies_adds_and_deletes(tmp_path: Path) -> None:
    demo_dir = tmp_path / "demo"
    demo.create_demo_tree(demo_dir)
    original_readme = (demo_dir / demo.MODIFIED_FIXTURE).read_text(encoding="utf-8")

    demo.apply_demo_mutations(demo_dir)

    new_readme = (demo_dir / demo.MODIFIED_FIXTURE).read_text(encoding="utf-8")
    assert new_readme != original_readme
    assert new_readme.startswith(original_readme)
    assert (demo_dir / demo.ADDED_FIXTURE).exists()
    assert not (demo_dir / demo.DELETED_FIXTURE).exists()


def test_reset_demo_tree_preserves_gitkeep_and_removes_everything_else(tmp_path: Path) -> None:
    demo_dir = tmp_path / "demo"
    demo.create_demo_tree(demo_dir)
    (demo_dir / ".gitkeep").write_text("")

    demo.reset_demo_tree(demo_dir)

    remaining = list(demo_dir.iterdir())
    assert remaining == [demo_dir / ".gitkeep"]


def test_reset_demo_tree_on_nonexistent_directory_does_not_raise(tmp_path: Path) -> None:
    demo.reset_demo_tree(tmp_path / "never-created")  # must be a silent no-op
