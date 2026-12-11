# -*- coding: utf-8 -*-
"""Правила для Python на регулярных выражениях (уровень анализа: regex).

Регексы дешевы и хорошо ловят шаблонные ошибки, но не понимают структуру кода,
поэтому каждое правило имеет отсев ложных срабатываний (is_candidate).
"""

from __future__ import annotations

import re
from typing import List

from ...models import Finding
from ..base import LANG_PYTHON, FileContext, RegexRule

# Переменные и ключи, значение которых не является секретом.
SAFE_VALUE = re.compile(
    r"^(?:\s*(?:None|True|False|null|''|\"\"|0|\.\.\.)\s*)$",
    re.IGNORECASE,
)
SAFE_PREFIXES = ("os.environ", "os.getenv", "getenv", "config", "settings", "self._")

# Форма настоящего учётного токена: префикс провайдера или длинная случайная строка.
# Нужна, чтобы отличать фикстуру теста ("Passw0rd!") от реально утёкшего ключа.
TOKEN_SHAPE = re.compile(
    r"(?:gh[pousr]_[A-Za-z0-9]{16,}"
    r"|glpat-[A-Za-z0-9_\-]{16,}"
    r"|AKIA[0-9A-Z]{12,}"
    r"|ASIA[0-9A-Z]{12,}"
    r"|sk-[A-Za-z0-9_\-]{16,}"
    r"|xox[baprs]-[A-Za-z0-9\-]{10,}"
    r"|AIza[0-9A-Za-z_\-]{20,}"
    r"|-----BEGIN [A-Z ]*PRIVATE KEY-----"
    r"|[A-Za-z0-9+/=_\-]{32,})"
)


class HardcodedSecretRule(RegexRule):
    """Пароль/ключ/токен, записанные литералом в коде."""

    rule_id = "PY006"
    title = "Захардкоженный секрет"
    severity = "HIGH"
    confidence = "MEDIUM"
    cwe = "CWE-798"
    languages = (LANG_PYTHON,)
    ignore_case = True
    patterns = (
        r"(?:password|passwd|pwd|secret|token|api[_-]?key|apikey|access[_-]?key|private[_-]?key)\s*(?::\s*[\w\[][\w\[\]., ]*)?\s*=\s*(?P<value>[^\n]+)",
    )
    message = "Секрет задан литералом в коде — нужен ввод из окружения или Vault"

    def is_candidate(
        self, context: FileContext, match: "re.Match[str]", lineno: int
    ) -> bool:
        value = (match.groupdict().get("value") or "").split("#", 1)[0].strip()
        if SAFE_VALUE.match(value):
            return False
        if not (value.startswith(("'", '\"', "b'", 'b\"', "f'", 'f\"'))):
            return False
        lowered = value.lower().lstrip("bf")
        if lowered.startswith(SAFE_PREFIXES):
            return False
        inner = value.strip("'\"")
        if len(inner) < 4:
            return False
        # Точность №1: форма настоящего секрета (префикс провайдера, ключ AWS,
        # PEM или длинная случайная строка) — находка в любом файле, включая
        # тестовый корпус: такой ключ опасен везде.
        if TOKEN_SHAPE.search(inner):
            return True
        # Точность №2: в тестовом корпусе литерал — это входные данные теста
        # («Passw0rd!» в conftest.py), а не утёкший секрет продукта. Правило
        # здесь не отключается: секреты правильной формы ловятся строкой выше,
        # и в коде продукта (не тест) проверка ниже срабатывает как раньше.
        if context.is_test_file():
            return False
        return True

    def check(self, context: FileContext) -> List[Finding]:
        findings = super().check(context)
        for finding in findings:
            finding.extra["redacted"] = True
            finding.snippet = self._redact(finding.snippet)
        return findings

    @staticmethod
    def _redact(snippet: str) -> str:
        return re.sub(
            r"(['\"])([^'\"]{3})[^'\"]*(['\"])",
            lambda m: m.group(1) + m.group(2) + "***" + m.group(3),
            snippet,
        )


class WeakCryptoRule(RegexRule):
    """MD5/SHA-1 в качестве криптографической функции."""

    rule_id = "PY007"
    title = "Слабый алгоритм хеширования"
    severity = "MEDIUM"
    confidence = "HIGH"
    cwe = "CWE-327"
    languages = (LANG_PYTHON,)
    patterns = (
        r"hashlib\.(?:md5|sha1)\s*\(",
        r"(?:^|[^\w.])md5\s*\(\s*(?:\)|b?['\"])",
        r"(?:^|[^\w.])sha1\s*\(\s*(?:\)|b?['\"])",
    )
    message = "Использован MD5/SHA-1: для защиты нужны SHA-256 или сильнее"

    def is_candidate(
        self, context: FileContext, match: "re.Match[str]", lineno: int
    ) -> bool:
        line = match.string
        # Комментарий или строка с описанием алгоритма — не находка.
        stripped = line.strip()
        if stripped.startswith("#"):
            return False
        if "CWE-327" in line or "слабый" in line.lower():
            return False
        return True


PYTHON_REGEX_RULES = (HardcodedSecretRule, WeakCryptoRule)

__all__ = ["HardcodedSecretRule", "WeakCryptoRule", "PYTHON_REGEX_RULES"]
