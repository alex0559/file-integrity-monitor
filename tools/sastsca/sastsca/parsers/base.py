# -*- coding: utf-8 -*-
"""Базовый класс парсера манифеста зависимостей.

Вынесен в отдельный модуль, чтобы конкретные парсеры не импортировали
родительский пакет (иначе получается циклический импорт).
"""

from __future__ import annotations

from pathlib import Path
from typing import List

from ..models import Dependency


class ManifestParser:
    """Разбирает один файл манифеста в список прямых зависимостей."""

    filename: str = ""

    def matches(self, path: Path) -> bool:
        return Path(path).name == self.filename

    def parse(self, path: Path) -> List[Dependency]:
        raise NotImplementedError


__all__ = ["ManifestParser"]
