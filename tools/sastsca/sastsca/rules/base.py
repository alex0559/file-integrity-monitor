# -*- coding: utf-8 -*-
"""Базовые классы правил SAST: контекст файла, regex-правило, AST-правило.

Иерархия: Rule (абстрактное) -> RegexRule | PythonAstRule.
Поиск по AST реализован через шаблон «посетитель»: правило объявляет методы
on_<ТипУзла>, а AstRuleVisitor вызывает их при обходе дерева.
"""

from __future__ import annotations

import ast
import re
import tokenize
from abc import ABC, abstractmethod
from io import StringIO
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

from ..models import Finding

LANG_PYTHON = "python"
LANG_JS = "javascript"

EXTENSION_LANGUAGE: Dict[str, str] = {
    ".py": LANG_PYTHON,
    ".js": LANG_JS,
    ".mjs": LANG_JS,
    ".cjs": LANG_JS,
    ".jsx": LANG_JS,
}


def detect_language(path: Path) -> Optional[str]:
    return EXTENSION_LANGUAGE.get(Path(path).suffix.lower())


class FileContext:
    """Файл, подготовленный к анализу: текст, строки, кэш AST."""

    def __init__(self, path: Path, relative: str, text: str) -> None:
        self.path = Path(path)
        self.relative = str(relative).replace("\\", "/")
        self.text = text
        self.lines: List[str] = text.splitlines()
        self.language = detect_language(path)
        self._tree: Optional[ast.Module] = None
        self._parsed = False
        self._string_spans: Optional[Dict[int, List[Tuple[int, int]]]] = None

    def tree(self) -> Optional[ast.Module]:
        """AST разбирается один раз; синтаксическая ошибка => None."""
        if not self._parsed:
            self._parsed = True
            try:
                self._tree = ast.parse(self.text, filename=self.relative)
            except (SyntaxError, ValueError):
                self._tree = None
        return self._tree

    def line(self, lineno: int) -> str:
        if 1 <= lineno <= len(self.lines):
            return self.lines[lineno - 1]
        return ""

    def snippet(self, lineno: int, width: int = 160) -> str:
        return self.line(lineno).strip()[:width]

    def string_spans(self) -> Dict[int, List[Tuple[int, int]]]:
        """Интервалы строковых литералов и комментариев по строкам: [начало, конец).

        Нужны, чтобы regex-правила не считали находкой текст, который лежит внутри
        строки или комментария: например, учебный пример кода в тесте — это данные,
        а не исполняемый код. Для не-Python файлов возвращается пустой словарь.
        """
        if self._string_spans is not None:
            return self._string_spans
        spans: Dict[int, List[Tuple[int, int]]] = {}
        self._string_spans = spans
        if self.language != LANG_PYTHON:
            return spans
        try:
            tokens = list(tokenize.generate_tokens(StringIO(self.text).readline))
        except (tokenize.TokenError, IndentationError, SyntaxError):
            return spans
        for token in tokens:
            if token.type not in (tokenize.STRING, tokenize.COMMENT):
                continue
            (start_row, start_col) = token.start
            (end_row, end_col) = token.end
            for row in range(start_row, end_row + 1):
                begin = start_col if row == start_row else 0
                finish = end_col if row == end_row else len(self.line(row))
                spans.setdefault(row, []).append((begin, finish))
        return spans

    def inside_string_or_comment(self, lineno: int, column: int) -> bool:
        """Точка (строка, столбец с нуля) попадает в литерал или комментарий.""" 
        for begin, finish in self.string_spans().get(lineno, ()):
            if begin <= column < max(finish, begin + 1):
                return True
        return False

    def is_test_file(self) -> bool:
        """Файл относится к тестовому корпусу (фикстуры, тесты, conftest.py).""" 
        parts = [part for part in self.relative.split("/") if part]
        if not parts:
            return False
        name = parts[-1]
        if name == "conftest.py" or name.startswith("test_") or name.endswith("_test.py"):
            return True
        if name.endswith(("_test.js", ".test.js", "_test.jsx", ".spec.js")):
            return True
        return any(part in ("tests", "test") for part in parts[:-1])


class Rule(ABC):
    """Абстрактное правило. Наследники задают метаданные и метод check()."""

    rule_id: str = ""
    title: str = ""
    severity: str = "MEDIUM"
    confidence: str = "MEDIUM"
    cwe: str = ""
    languages: Tuple[str, ...] = ()
    level: str = "regex"
    description: str = ""

    def applies_to(self, context: FileContext) -> bool:
        if not self.languages:
            return True
        return context.language in self.languages

    @abstractmethod
    def check(self, context: FileContext) -> List[Finding]:
        """Возвращает список находок для одного файла."""

    def make_finding(
        self,
        context: FileContext,
        line: int,
        column: int = 1,
        message: str = "",
        snippet: Optional[str] = None,
        **extra: Any,
    ) -> Finding:
        """Фабрика находок: единый формат во всех правилах."""
        return Finding(
            rule_id=self.rule_id,
            title=self.title,
            severity=self.severity,
            confidence=self.confidence,
            category="SAST",
            cwe=self.cwe,
            level=self.level,
            file=context.relative,
            line=max(int(line), 1),
            column=max(int(column), 1),
            message=message or self.title,
            snippet=snippet if snippet is not None else context.snippet(line),
            extra=dict(extra),
        )


class RegexRule(Rule):
    """Правило на регулярных выражениях: построчный поиск по файлу."""

    level = "regex"
    patterns: Sequence[str] = ()
    message = ""
    ignore_case = False

    def __init__(self) -> None:
        flags = re.IGNORECASE if self.ignore_case else 0
        self._compiled = [re.compile(pattern, flags) for pattern in self.patterns]

    def is_candidate(
        self, context: FileContext, match: "re.Match[str]", lineno: int
    ) -> bool:
        """Точка расширения для отсева ложных срабатываний в наследниках."""
        return True

    @staticmethod
    def skip_inside_literal() -> bool:
        """\u0421\u0447\u0438\u0442\u0430\u0442\u044c \u043b\u0438 \u0441\u043e\u0432\u043f\u0430\u0434\u0435\u043d\u0438\u044f \u0432\u043d\u0443\u0442\u0440\u0438 \u0441\u0442\u0440\u043e\u043a/\u043a\u043e\u043c\u043c\u0435\u043d\u0442\u0430\u0440\u0438\u0435\u0432 \u0442\u0435\u043a\u0441\u0442\u043e\u043c, \u0430 \u043d\u0435 \u043a\u043e\u0434\u043e\u043c.

        \u041f\u043e \u0443\u043c\u043e\u043b\u0447\u0430\u043d\u0438\u044e \u2014 \u0434\u0430: \u0442\u0435\u043a\u0441\u0442 \u0432 \u043b\u0438\u0442\u0435\u0440\u0430\u043b\u0435 \u043d\u0435 \u0438\u0441\u043f\u043e\u043b\u043d\u044f\u0435\u0442\u0441\u044f, \u043f\u043e\u044d\u0442\u043e\u043c\u0443 \u043d\u0435 \u044f\u0432\u043b\u044f\u0435\u0442\u0441\u044f \u0443\u044f\u0437\u0432\u0438\u043c\u043e\u0441\u0442\u044c\u044e.
        \u041f\u0440\u0430\u0432\u0438\u043b\u043e \u043c\u043e\u0436\u0435\u0442 \u043f\u0435\u0440\u0435\u043e\u043f\u0440\u0435\u0434\u0435\u043b\u0438\u0442\u044c \u044d\u0442\u043e, \u0435\u0441\u043b\u0438 \u0435\u043c\u0443 \u043d\u0443\u0436\u043d\u044b \u0441\u043e\u0432\u043f\u0430\u0434\u0435\u043d\u0438\u044f \u0432\u0435\u0443\u0442\u0440\u0438 \u0441\u0442\u0440\u043e\u043a.
        """
        return True

    def check(self, context: FileContext) -> List[Finding]:
        findings: List[Finding] = []
        skip_literals = self.skip_inside_literal()
        for lineno, line in enumerate(context.lines, start=1):
            for pattern in self._compiled:
                matched = False
                for match in pattern.finditer(line):
                    if skip_literals and context.inside_string_or_comment(lineno, match.start()):
                        continue
                    if not self.is_candidate(context, match, lineno):
                        continue
                    findings.append(
                        self.make_finding(
                            context,
                            lineno,
                            match.start() + 1,
                            self.message or self.title,
                            matched=match.group(0)[:80],
                        )
                    )
                    matched = True
                    break
                if matched:
                    break
        return findings


class AstRuleVisitor(ast.NodeVisitor):
    """Посетитель AST: передаёт узлы в методы on_<ТипУзла> конкретного правила."""

    def __init__(self, rule: "PythonAstRule", context: FileContext) -> None:
        self.rule = rule
        self.context = context
        self.findings: List[Finding] = []

    def visit(self, node: ast.AST) -> None:  # type: ignore[override]
        handler = getattr(self.rule, "on_" + type(node).__name__, None)
        if handler is not None:
            for finding in handler(node, self.context) or ():
                if finding is not None:
                    self.findings.append(finding)
        self.generic_visit(node)


class PythonAstRule(Rule):
    """Правило, работающее по синтаксическому дереву Python."""

    level = "ast"
    languages = (LANG_PYTHON,)

    def check(self, context: FileContext) -> List[Finding]:
        tree = context.tree()
        if tree is None:
            return []
        visitor = AstRuleVisitor(self, context)
        visitor.visit(tree)
        return visitor.findings


def is_constant(node: ast.AST) -> bool:
    """Литерал: f-строки литералами не считаются."""
    return isinstance(node, ast.Constant)


def call_name(node: ast.Call) -> str:
    """Полное имя вызываемого: 'eval', 'subprocess.run', 'os.system'."""
    func = node.func
    if isinstance(func, ast.Name):
        return func.id
    if isinstance(func, ast.Attribute):
        parts = [func.attr]
        current: Any = func.value
        while isinstance(current, ast.Attribute):
            parts.append(current.attr)
            current = current.value
        if isinstance(current, ast.Name):
            parts.append(current.id)
        return ".".join(reversed(parts))
    return ""


def keyword_value(node: ast.Call, name: str) -> Optional[ast.AST]:
    for keyword in node.keywords:
        if keyword.arg == name:
            return keyword.value
    return None


def has_string_formatting(node: ast.AST) -> bool:
    """Есть ли подстановка в строку (f-string, %, .format, конкатенация)."""
    for child in ast.walk(node):
        if isinstance(child, ast.JoinedStr):
            return True
        if isinstance(child, ast.BinOp) and isinstance(child.op, (ast.Mod, ast.Add)):
            if isinstance(child.left, ast.Constant) and isinstance(child.left.value, str):
                return True
        if isinstance(child, ast.Call) and isinstance(child.func, ast.Attribute):
            if child.func.attr == "format":
                return True
    return False
