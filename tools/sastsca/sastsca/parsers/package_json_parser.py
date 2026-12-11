# -*- coding: utf-8 -*-
"""Парсер package.json (SCA: экосистема npm)."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any, Dict, List, Optional

from ..models import Dependency
from .base import ManifestParser

_REQUIRED_SECTIONS = ("dependencies", "devDependencies", "optionalDependencies")
_VERSION = re.compile(r"^[~^=<>v ]*(\d+\.\d+\.\d+[A-Za-z0-9.+-]*)$")


class PackageJsonParser(ManifestParser):
    """package.json: берутся только секции зависимостей, а не весь файл."""

    filename = "package.json"

    def parse(self, path: Path) -> List[Dependency]:
        path = Path(path)
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except json.JSONDecodeError as exc:
            raise ValueError("некорректный package.json: %s" % exc) from exc
        if not isinstance(data, dict):
            raise ValueError("package.json должен содержать объект")
        return self.parse_data(data, source=path.name)

    def parse_data(self, data: Dict[str, Any], source: str = "package.json") -> List[Dependency]:
        dependencies: List[Dependency] = []
        for section in _REQUIRED_SECTIONS:
            block = data.get(section)
            if not isinstance(block, dict):
                continue
            for name, specifier in block.items():
                spec = str(specifier).strip()
                dependencies.append(
                    Dependency(
                        name=str(name).strip(),
                        ecosystem="npm",
                        version=self._pinned(spec),
                        specifier=spec,
                        source="%s#%s" % (source, section),
                        line=0,
                    )
                )
        dependencies.sort(key=lambda d: d.name.lower())
        return dependencies

    @staticmethod
    def _pinned(specifier: str) -> Optional[str]:
        """Версия известна только при точном указании или ^/~/= префиксе."""
        match = _VERSION.match(specifier or "")
        if match:
            return match.group(1)
        return None


__all__ = ["PackageJsonParser"]
