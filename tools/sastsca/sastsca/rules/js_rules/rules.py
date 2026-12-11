# -*- coding: utf-8 -*-
"""Правила для JavaScript (уровень анализа: regex).

JS разбирается регулярными выражениями: точного AST-разбора без внешних
зависимостей нет, но для второго языка это приемлемый уровень.
"""

from __future__ import annotations

import re
from typing import List

from ...models import Finding
from ..base import LANG_JS, FileContext, RegexRule

_SAFE_SECRET_VALUE = re.compile(
    r"^(?:\s*(?:null|undefined|''|\"\"|0|process\.env\.[\w.]+|import\.meta\.env\.[\w.]+)\s*)$"
)


class JsHardcodedSecretRule(RegexRule):
    """Секрет литералом в JS/Node-коде."""

    rule_id = "JS001"
    title = "Захардкоженный секрет"
    severity = "HIGH"
    confidence = "MEDIUM"
    cwe = "CWE-798"
    languages = (LANG_JS,)
    ignore_case = True
    patterns = (
        r"(?:password|passwd|secret|token|api[_\-]?key|apikey|access[_\-]?key|private[_\-]?key)\s*[:=]\s*(?P<value>[^\n;]+)",
    )
    message = "Секрет задан литералом в коде — используйте переменные окружения"

    def is_candidate(
        self, context: FileContext, match: "re.Match[str]", lineno: int
    ) -> bool:
        value = (match.groupdict().get("value") or "").strip()
        if _SAFE_SECRET_VALUE.match(value):
            return False
        if not value.startswith(("'", '\"', "`")):
            return False
        stripped = value.strip("'\"`")
        if len(stripped) < 4:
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
            r"(['\"`])([^'\"`]{3})[^'\"`]*(['\"`])",
            lambda m: m.group(1) + m.group(2) + "***" + m.group(3),
            snippet,
        )


class JsEvalRule(RegexRule):
    """eval / new Function / строка в setTimeout."""

    rule_id = "JS002"
    title = "Динамическое исполнение кода"
    severity = "HIGH"
    confidence = "HIGH"
    cwe = "CWE-95"
    languages = (LANG_JS,)
    patterns = (
        r"(?:^|[^\w.$])eval\s*\(",
        r"new\s+Function\s*\(",
        r"set(?:Timeout|Interval)\s*\(\s*['\"`]",
    )
    message = "Код строкой исполняется через eval/Function — риск внедрения кода"

    def is_candidate(
        self, context: FileContext, match: "re.Match[str]", lineno: int
    ) -> bool:
        line = match.string.strip()
        if line.startswith(("//", "/*", "*")):
            return False
        return True


class JsInnerHtmlRule(RegexRule):
    """Вставка HTML строкой в DOM — типичный XSS."""

    rule_id = "JS003"
    title = "Вставка HTML строкой (XSS)"
    severity = "MEDIUM"
    confidence = "MEDIUM"
    cwe = "CWE-79"
    languages = (LANG_JS,)
    patterns = (
        r"\.innerHTML\s*=\s*(?!\s*['\"]\s*['\"])",
        r"\.outerHTML\s*=\s*",
        r"document\.write\s*\(",
        r"insertAdjacentHTML\s*\(",
    )
    message = "HTML собирается из данных и вставляется в DOM — риск XSS"

    def is_candidate(
        self, context: FileContext, match: "re.Match[str]", lineno: int
    ) -> bool:
        line = match.string.strip()
        if line.startswith(("//", "/*", "*")):
            return False
        return True


class JsWeakCryptoRule(RegexRule):
    """createHash('md5'|'sha1') и подобные слабые алгоритмы."""

    rule_id = "JS004"
    title = "Слабый алгоритм хеширования"
    severity = "MEDIUM"
    confidence = "HIGH"
    cwe = "CWE-327"
    languages = (LANG_JS,)
    ignore_case = True
    patterns = (
        r"createHash\s*\(\s*['\"`](?:md5|sha1)['\"`]",
        r"crypto\.(?:md5|sha1)\s*\(",
    )
    message = "MD5/SHA-1 в криптографии — нужен SHA-256 или сильнее"

    def is_candidate(
        self, context: FileContext, match: "re.Match[str]", lineno: int
    ) -> bool:
        line = match.string.strip()
        if line.startswith(("//", "/*", "*")):
            return False
        return True


JS_RULES = (
    JsHardcodedSecretRule,
    JsEvalRule,
    JsInnerHtmlRule,
    JsWeakCryptoRule,
)

__all__ = [
    "JsHardcodedSecretRule",
    "JsEvalRule",
    "JsInnerHtmlRule",
    "JsWeakCryptoRule",
    "JS_RULES",
]
