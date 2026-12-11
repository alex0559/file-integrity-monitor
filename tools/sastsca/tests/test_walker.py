# -*- coding: utf-8 -*-
"""Тесты обхода файлов: расширения, исключения, .gitignore, размер."""

from __future__ import annotations

from pathlib import Path

from sastsca.walker import walk


def test_walk_filters_by_extension(tmp_path: Path) -> None:
    (tmp_path / "a.py").write_text("print(1)\n", encoding="utf-8")
    (tmp_path / "b.js").write_text("let a = 1;\n", encoding="utf-8")
    (tmp_path / "c.txt").write_text("текст\n", encoding="utf-8")
    result = walk(tmp_path, extensions=[".py", ".js"])
    names = sorted(path.name for path in result.files)
    assert names == ["a.py", "b.js"]


def test_walk_skips_excluded_and_ignored_dirs(tmp_path: Path) -> None:
    (tmp_path / "keep.py").write_text("print(1)\n", encoding="utf-8")
    for directory in ("node_modules", "build"):
        path = tmp_path / directory / "x.py"
        path.parent.mkdir(parents=True)
        path.write_text("print(2)\n", encoding="utf-8")
    (tmp_path / ".gitignore").write_text("build/\n", encoding="utf-8")
    result = walk(tmp_path, extensions=[".py"], exclude=["node_modules/"], use_gitignore=True)
    assert [path.name for path in result.files] == ["keep.py"]


def test_walk_skips_oversized_files(tmp_path: Path) -> None:
    (tmp_path / "big.py").write_text("x = 1\n" * 100, encoding="utf-8")
    (tmp_path / "small.py").write_text("x = 1\n", encoding="utf-8")
    result = walk(tmp_path, extensions=[".py"], max_file_size=40)
    assert [path.name for path in result.files] == ["small.py"]
    assert len(result.skipped) == 1
