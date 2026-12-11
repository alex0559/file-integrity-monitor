# -*- coding: utf-8 -*-
"""Парсер requirements.txt (SCA: экосистема PyPI)."""

from __future__ import annotations

import re
from pathlib import Path
from typing import List, Optional, Tuple

from ..models import Dependency
from .base import ManifestParser

# PEP 508: имя[дополнения] оператор версия ; маркер окружения — берём левую часть.
_REQUIREMENT = re.compile(
    r"^\s*(?P<name>[A-Za-z0-9][A-Za-z0-9._-]*)\s*(?P<extras>\[[^\]]*\])?\s*"
    r"(?P<spec>(?:[<>=!~]=?\s*[^;,#]+)?)"
)
_PIN = re.compile(r"===?\s*([A-Za-z0-9._+!-]+)")


class RequirementsParser(ManifestParser):
    """requirements.txt: строки «имя==версия», опции, комментарии и -r/--hash."""

    filename = "requirements.txt"

    def parse(self, path: Path) -> List[Dependency]:
        path = Path(path)
        text = path.read_text(encoding="utf-8", errors="replace")
        return self.parse_text(text, source=path.name)

    def parse_text(self, text: str, source: str = "requirements.txt") -> List[Dependency]:
        dependencies: List[Dependency] = []
        for lineno, raw in enumerate(text.splitlines(), start=1):
            line = raw.split("#", 1)[0].strip()
            if not line:
                continue
            if line.startswith(("-r", "--requirement", "-e", "--editable", "--index-url", "-i", "--extra-index-url")):
                continue
            line = line.split(" --hash", 1)[0].strip()
            parsed = self._parse_line(line, source, lineno)
            if parsed is not None:
                dependencies.append(parsed)
        return dependencies

    def _parse_line(self, line: str, source: str, lineno: int) -> Optional[Dependency]:
        # Прямая ссылка на архив: имя@URL
        if " @ " in line:
            name_part, _, _url = line.partition(" @ ")
            name = re.split(r"[\[\s]", name_part.strip(), maxsplit=1)[0]
            if not name:
                return None
            return Dependency(name=name.lower(), ecosystem="PyPI", specifier="@url", source=source, line=lineno)
        match = _REQUIREMENT.match(line)
        if not match:
            return None
        name = match.group("name").lower()
        spec = " ".join(match.group("spec").split())
        return Dependency(
            name=name,
            ecosystem="PyPI",
            version=self._pinned(spec),
            specifier=spec,
            source=source,
            line=lineno,
        )

    @staticmethod
    def _pinned(spec: str) -> Optional[str]:
        """Версия считается известной только при точном закреплении (== или ===)."""
        match = _PIN.search(spec or "")
        if not match:
            return None
        return match.group(1).strip()


__all__ = ["RequirementsParser"]
