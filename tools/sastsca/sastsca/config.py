# -*- coding: utf-8 -*-
"""Загрузка конфигурации .sastsca.yml (правила, порог, исключения путей).

Если установлен PyYAML — используется он. Если нет, работает встроенный
разбор подмножества YAML (словари, списки, скаляры), поэтому обязательных
внешних зависимостей у анализатора нет.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

CONFIG_NAME = ".sastsca.yml"
CACHE_DIR_NAME = ".sastsca-cache"

DEFAULT_CONFIG: Dict[str, Any] = {
    "scan": {
        "exclude": [
            ".git/",
            ".venv/",
            "venv/",
            "node_modules/",
            "dist/",
            "build/",
            "__pycache__/",
            ".sastsca-cache/",
        ],
        "include_extensions": [".py", ".js", ".mjs", ".cjs", ".jsx"],
        "max_file_size": 2097152,
        "use_gitignore": True,
    },
    "rules": {"enabled": [], "disabled": [], "ignore": {}},
    "fail_on": "high",
    "min_severity": "low",
    "suppressions": {"enabled": True},
    "sca": {
        "enabled": True,
        "online": True,
        "cache_dir": CACHE_DIR_NAME,
        "cache_ttl_hours": 24,
        "offline_data": ".sastsca-osv.json",
        "timeout": 10,
        "max_queries": 40,
    },
}


class ConfigError(Exception):
    """Ошибка конфигурации — код возврата 2."""


def _scalar(text: str) -> Any:
    value = text.strip()
    if not value:
        return ""
    if value[0] in "\"'":
        quote = value[0]
        end = value.find(quote, 1)
        return value[1:end] if end > 0 else value[1:]
    if value.startswith("[") and value.endswith("]"):
        inner = value[1:-1].strip()
        return [] if not inner else [_scalar(part) for part in inner.split(",")]
    lowered = value.lower()
    if lowered in ("true", "yes", "on"):
        return True
    if lowered in ("false", "no", "off"):
        return False
    if lowered in ("null", "~", "none"):
        return None
    try:
        return int(value)
    except ValueError:
        pass
    try:
        return float(value)
    except ValueError:
        return value


def _strip_comment(line: str) -> str:
    out: List[str] = []
    quote: Optional[str] = None
    for ch in line:
        if quote:
            out.append(ch)
            if ch == quote:
                quote = None
            continue
        if ch in "\"'":
            quote = ch
            out.append(ch)
            continue
        if ch == "#":
            break
        out.append(ch)
    return "".join(out).rstrip()


def _to_lines(text: str) -> List[Tuple[int, str]]:
    result: List[Tuple[int, str]] = []
    for raw in text.splitlines():
        if not raw.strip() or raw.lstrip().startswith("#"):
            continue
        cleaned = _strip_comment(raw)
        if not cleaned.strip():
            continue
        indent = len(cleaned) - len(cleaned.lstrip(" "))
        result.append((indent, cleaned.strip()))
    return result


class _SimpleYaml:
    """Рекурсивный разбор подмножества YAML без внешних библиотек."""

    def __init__(self, lines: List[Tuple[int, str]]) -> None:
        self.lines = lines
        self.pos = 0

    def parse(self) -> Any:
        if not self.lines:
            return {}
        value = self._block(self.lines[0][0])
        if isinstance(value, dict):
            return value
        raise ConfigError("корневой элемент конфигурации должен быть словарём")

    def _block(self, indent: int) -> Any:
        if self.pos >= len(self.lines):
            return {}
        if self.lines[self.pos][1].startswith("- "):
            return self._list(indent)
        return self._mapping(indent)

    def _list(self, indent: int) -> List[Any]:
        items: List[Any] = []
        while (
            self.pos < len(self.lines)
            and self.lines[self.pos][0] == indent
            and self.lines[self.pos][1].startswith("- ")
        ):
            items.append(_scalar(self.lines[self.pos][1][2:]))
            self.pos += 1
        return items

    def _mapping(self, indent: int) -> Dict[str, Any]:
        mapping: Dict[str, Any] = {}
        while self.pos < len(self.lines):
            line_indent, text = self.lines[self.pos]
            if line_indent != indent or text.startswith("- "):
                break
            key, sep, rest = text.partition(":")
            if not sep:
                raise ConfigError("не удалось разобрать строку: %r" % text)
            key = key.strip().strip("\"'")
            rest = rest.strip()
            self.pos += 1
            if rest:
                mapping[key] = _scalar(rest)
            elif self.pos < len(self.lines) and self.lines[self.pos][0] > indent:
                mapping[key] = self._block(self.lines[self.pos][0])
            elif (
                self.pos < len(self.lines)
                and self.lines[self.pos][0] == indent
                and self.lines[self.pos][1].startswith("- ")
            ):
                mapping[key] = self._list(indent)
            else:
                mapping[key] = {}
        return mapping


def parse_simple_yaml(text: str) -> Dict[str, Any]:
    """Разбор подмножества YAML (fallback без PyYAML)."""
    return _SimpleYaml(_to_lines(text)).parse()


def _merge(base: Dict[str, Any], override: Dict[str, Any]) -> Dict[str, Any]:
    result = dict(base)
    for key, value in override.items():
        if isinstance(value, dict) and isinstance(result.get(key), dict):
            result[key] = _merge(result[key], value)
        else:
            result[key] = value
    return result


@dataclass
class Config:
    """Действующая конфигурация прогона."""

    data: Dict[str, Any] = field(default_factory=lambda: dict(DEFAULT_CONFIG))
    source: Optional[Path] = None
    warnings: List[str] = field(default_factory=list)

    @property
    def exclude(self) -> List[str]:
        return [str(item) for item in self.data.get("scan", {}).get("exclude") or []]

    @property
    def include_extensions(self) -> List[str]:
        raw = self.data.get("scan", {}).get("include_extensions") or []
        return [str(item).lower() for item in raw]

    @property
    def max_file_size(self) -> int:
        try:
            return int(self.data.get("scan", {}).get("max_file_size", 2097152))
        except (TypeError, ValueError):
            return 2097152

    @property
    def use_gitignore(self) -> bool:
        return bool(self.data.get("scan", {}).get("use_gitignore", True))

    @property
    def enabled_rules(self) -> List[str]:
        return [str(item) for item in self.data.get("rules", {}).get("enabled") or []]

    @property
    def disabled_rules(self) -> List[str]:
        return [str(item) for item in self.data.get("rules", {}).get("disabled") or []]

    @property
    def rule_ignores(self) -> Dict[str, Any]:
        return dict(self.data.get("rules", {}).get("ignore") or {})

    @property
    def fail_on(self) -> str:
        return str(self.data.get("fail_on") or "high").upper()

    @property
    def min_severity(self) -> str:
        return str(self.data.get("min_severity") or "low").upper()

    @property
    def suppressions_enabled(self) -> bool:
        return bool(self.data.get("suppressions", {}).get("enabled", True))

    @property
    def sca(self) -> Dict[str, Any]:
        return dict(self.data.get("sca") or {})

    @classmethod
    def load(cls, start: Path, explicit: Optional[Path] = None) -> "Config":
        """Ищет .sastsca.yml вверх по дереву от каталога проекта."""
        cfg = cls()
        path: Optional[Path] = explicit
        if path is None:
            base = start.resolve()
            for candidate_dir in [base, *base.parents]:
                candidate = candidate_dir / CONFIG_NAME
                if candidate.is_file():
                    path = candidate
                    break
        if path is None:
            return cfg
        if not path.is_file():
            raise ConfigError("файл конфигурации не найден: %s" % path)
        text = path.read_text(encoding="utf-8")
        loaded: Dict[str, Any] = {}
        if text.strip():
            try:
                import yaml  # type: ignore
            except ImportError:  # pragma: no cover - зависит от окружения
                loaded = parse_simple_yaml(text)
                cfg.warnings.append(
                    "PyYAML не найден: использован встроенный разбор YAML"
                )
            else:
                data = yaml.safe_load(text) or {}
                if not isinstance(data, dict):
                    raise ConfigError("конфигурация должна быть словарём: %s" % path)
                loaded = data
        cfg.data = _merge(DEFAULT_CONFIG, loaded)
        cfg.source = path
        return cfg
