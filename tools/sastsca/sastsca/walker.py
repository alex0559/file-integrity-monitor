# -*- coding: utf-8 -*-
"""Обход файлов проекта: фильтрация по расширениям, .gitignore и исключениям.

Walker ничего не знает о правилах — только собирает пути (принцип
разделения ответственности из п. 1.2 задания).
"""

from __future__ import annotations

import fnmatch
import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterable, List, Optional

BINARY_EXTENSIONS = {
    ".exe", ".dll", ".so", ".dylib", ".pyc", ".pyo", ".zip", ".gz", ".tar",
    ".png", ".jpg", ".jpeg", ".gif", ".ico", ".pdf", ".woff", ".woff2",
    ".ttf", ".mp4", ".webp", ".csv", ".xlsx", ".docx", ".lockb",
}


@dataclass
class GitIgnore:
    """Минимальная реализация правил .gitignore."""

    patterns: List[str] = field(default_factory=list)
    base: Optional[Path] = None

    @classmethod
    def load(cls, root: Path) -> "GitIgnore":
        path = root / ".gitignore"
        if not path.is_file():
            return cls([], root)
        patterns: List[str] = []
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            return cls([], root)
        for raw in text.splitlines():
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            if line.startswith("!"):
                patterns.append("!" + line[1:].lstrip("/"))
                continue
            patterns.append(line)
        return cls(patterns, root)

    def _match_one(self, pattern: str, relative: str, is_dir: bool) -> bool:
        pattern = pattern.strip()
        if not pattern:
            return False
        directory_only = pattern.endswith("/")
        pattern = pattern.rstrip("/")
        anchored = pattern.startswith("/")
        pattern = pattern.lstrip("/")
        if directory_only and not is_dir:
            parts = relative.split("/")
            return any(fnmatch.fnmatch(part, pattern) for part in parts[:-1])
        if anchored or "/" in pattern:
            return fnmatch.fnmatch(relative, pattern) or fnmatch.fnmatch(
                relative, pattern + "/*"
            )
        parts = relative.split("/")
        return any(fnmatch.fnmatch(part, pattern) for part in parts)

    def ignored(self, relative: str, is_dir: bool) -> bool:
        relative = relative.replace(os.sep, "/")
        result = False
        for pattern in self.patterns:
            negate = pattern.startswith("!")
            body = pattern[1:] if negate else pattern
            if self._match_one(body, relative, is_dir):
                result = not negate
        return result


@dataclass
class WalkResult:
    files: List[Path] = field(default_factory=list)
    skipped: List[str] = field(default_factory=list)
    root: Optional[Path] = None


def _normalize_exclude(patterns: Iterable[str]) -> List[str]:
    return [
        str(p).strip().replace(os.sep, "/").strip("/")
        for p in patterns
        if str(p).strip()
    ]


def walk(
    root: Path,
    extensions: Iterable[str],
    exclude: Iterable[str] = (),
    use_gitignore: bool = True,
    max_file_size: int = 2097152,
    follow_symlinks: bool = False,
) -> WalkResult:
    """Рекурсивный обход каталога с учётом .gitignore и списка исключений."""
    root = Path(root).resolve()
    if not root.exists():
        raise FileNotFoundError("путь не существует: %s" % root)
    if not root.is_dir():
        raise NotADirectoryError("путь не является каталогом: %s" % root)

    exts = {str(e).lower() for e in extensions}
    excludes = _normalize_exclude(exclude)
    gitignore = GitIgnore.load(root) if use_gitignore else GitIgnore([], root)
    result = WalkResult(root=root)

    for current_dir, dirnames, filenames in os.walk(root, followlinks=follow_symlinks):
        current = Path(current_dir)
        rel_dir = current.relative_to(root).as_posix()
        rel_dir = "" if rel_dir == "." else rel_dir

        kept_dirs = []
        for name in sorted(dirnames):
            rel = ("%s/%s" % (rel_dir, name)).lstrip("/")
            if name == ".git":
                result.skipped.append(rel)
                continue
            if _excluded(rel, name, excludes) or gitignore.ignored(rel, True):
                result.skipped.append(rel)
                continue
            kept_dirs.append(name)
        dirnames[:] = kept_dirs

        for name in sorted(filenames):
            full = current / name
            rel = ("%s/%s" % (rel_dir, name)).lstrip("/")
            suffix = full.suffix.lower()
            if suffix in BINARY_EXTENSIONS:
                result.skipped.append(rel)
                continue
            if exts and suffix not in exts:
                continue
            if _excluded(rel, name, excludes) or gitignore.ignored(rel, False):
                result.skipped.append(rel)
                continue
            try:
                if not follow_symlinks and full.is_symlink():
                    result.skipped.append(rel)
                    continue
                size = full.stat().st_size
            except OSError:
                result.skipped.append(rel)
                continue
            if size > max_file_size:
                result.skipped.append(rel)
                continue
            result.files.append(full)
    return result


def _excluded(relative: str, name: str, excludes: List[str]) -> bool:
    for pattern in excludes:
        if not pattern:
            continue
        if fnmatch.fnmatch(relative, pattern) or fnmatch.fnmatch(name, pattern):
            return True
        if relative == pattern or relative.startswith(pattern + "/"):
            return True
    return False
