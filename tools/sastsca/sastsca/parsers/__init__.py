# -*- coding: utf-8 -*-
"""Парсеры манифестов зависимостей (SCA).

Каждый парсер — отдельный класс с методом parse(path) -> List[Dependency].
Реестр PARSERS позволяет добавить новый формат, не меняя движок.
"""

from __future__ import annotations

from pathlib import Path
from typing import Dict, List, Type

from ..models import Dependency
from .base import ManifestParser
from .package_json_parser import PackageJsonParser
from .requirements_parser import RequirementsParser


PARSERS: List[Type[ManifestParser]] = [RequirementsParser, PackageJsonParser]

MANIFEST_NAMES = {parser.filename for parser in PARSERS}


def parse_manifests(root: Path) -> Dict[str, List[Dependency]]:
    """Находит все манифесты в дереве проекта и разбирает их.

    Возвращает словарь «относительный путь манифеста -> список зависимостей».
    """
    root = Path(root).resolve()
    result: Dict[str, List[Dependency]] = {}
    skip_dirs = {".git", "node_modules", ".venv", "venv", "dist", "build", "__pycache__"}
    for path in sorted(root.rglob("*")):
        if not path.is_file():
            continue
        parts = set(path.relative_to(root).parts[:-1])
        if parts & skip_dirs:
            continue
        for parser_cls in PARSERS:
            parser = parser_cls()
            if not parser.matches(path):
                continue
            relative = path.relative_to(root).as_posix()
            try:
                result[relative] = parser.parse(path)
            except (OSError, ValueError):
                result[relative] = []
            break
    return result


__all__ = [
    "ManifestParser",
    "PARSERS",
    "MANIFEST_NAMES",
    "parse_manifests",
    "RequirementsParser",
    "PackageJsonParser",
]
