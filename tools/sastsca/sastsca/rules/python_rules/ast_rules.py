# -*- coding: utf-8 -*-
"""Правила для Python, работающие по AST (уровень анализа: AST).

Каждое правило — класс-наследник PythonAstRule; обработчики называются
on_<ТипУзла> и возвращают готовые находки. Такой подход даёт меньше ложных
срабатываний, чем регулярные выражения: учитывается структура вызова,
а не только текст строки.
"""

from __future__ import annotations

import ast
from typing import List

from ...models import Finding
from ..base import (
    FileContext,
    PythonAstRule,
    call_name,
    has_string_formatting,
    is_constant,
    keyword_value,
)

SQL_EXEC_METHODS = ("execute", "executemany", "executescript")
SHELL_FUNCS = (
    "subprocess.run",
    "subprocess.call",
    "subprocess.check_call",
    "subprocess.check_output",
    "subprocess.Popen",
)
DESERIALIZE_FUNCS = ("pickle.load", "pickle.loads", "cPickle.loads", "marshal.loads")


class SqlInjectionRule(PythonAstRule):
    """SQL-запрос собирается строкой и уходит в execute() без параметров."""

    rule_id = "PY001"
    title = "Возможная SQL-инъекция"
    severity = "HIGH"
    confidence = "MEDIUM"
    cwe = "CWE-89"
    description = (
        "Метод execute/executemany получил строку, собранную подстановкой "
        "(f-строка, %, .format, конкатенация). Параметризованный запрос "
        "вида execute(sql, (a, b)) этой находкой не помечается."
    )

    def on_Call(self, node: ast.Call, context: FileContext) -> List[Finding]:
        name = call_name(node)
        if not name or name.rsplit(".", 1)[-1] not in SQL_EXEC_METHODS:
            return []
        if not node.args:
            return []
        query = node.args[0]
        if is_constant(query) and not has_string_formatting(query):
            return []
        if not has_string_formatting(query):
            return []
        return [
            self.make_finding(
                context,
                node.lineno,
                node.col_offset + 1,
                "SQL-запрос собирается через подстановку строки: %s(...)" % name,
                call=name,
            )
        ]


class EvalExecRule(PythonAstRule):
    """eval/exec над нелитеральным выражением."""

    rule_id = "PY002"
    title = "Динамическое исполнение кода (eval/exec)"
    severity = "HIGH"
    confidence = "HIGH"
    cwe = "CWE-95"
    description = (
        "eval/exec с аргументом, который не является литералом, позволяет "
        "выполнить произвольный код при подмене входных данных."
    )

    def on_Call(self, node: ast.Call, context: FileContext) -> List[Finding]:
        name = call_name(node)
        if name not in ("eval", "exec"):
            return []
        if node.args and is_constant(node.args[0]):
            return []
        return [
            self.make_finding(
                context,
                node.lineno,
                node.col_offset + 1,
                "%s() вызван с нелитеральным аргументом" % name,
                call=name,
            )
        ]


class SubprocessShellRule(PythonAstRule):
    """shell=True или os.system/os.popen с подстановкой в командную строку."""

    rule_id = "PY003"
    title = "Запуск команды ОС через shell"
    severity = "HIGH"
    confidence = "MEDIUM"
    cwe = "CWE-78"
    description = (
        "subprocess с shell=True либо os.system/os.popen разбирают строку в "
        "командной оболочке; при подстановке внешних данных это инъекция команд."
    )

    def _shell_true(self, node: ast.Call) -> bool:
        value = keyword_value(node, "shell")
        return isinstance(value, ast.Constant) and value.value is True

    def on_Call(self, node: ast.Call, context: FileContext) -> List[Finding]:
        name = call_name(node)
        if name in SHELL_FUNCS and self._shell_true(node):
            return [
                self.make_finding(
                    context,
                    node.lineno,
                    node.col_offset + 1,
                    "%s(...) с shell=True" % name,
                    call=name,
                )
            ]
        if name in ("os.system", "os.popen"):
            if node.args and not is_constant(node.args[0]):
                return [
                    self.make_finding(
                        context,
                        node.lineno,
                        node.col_offset + 1,
                        "%s() с командой, собранной из переменных" % name,
                        call=name,
                    )
                ]
        return []


class UnsafeDeserializationRule(PythonAstRule):
    """pickle/yaml.load без безопасного загрузчика."""

    rule_id = "PY004"
    title = "Небезопасная десериализация"
    severity = "HIGH"
    confidence = "HIGH"
    cwe = "CWE-502"
    description = (
        "pickle и yaml.load со стандартным загрузчиком исполняют код из "
        "входных данных; вместо них нужны json и yaml.safe_load."
    )

    def on_Call(self, node: ast.Call, context: FileContext) -> List[Finding]:
        name = call_name(node)
        if name in DESERIALIZE_FUNCS:
            return [
                self.make_finding(
                    context,
                    node.lineno,
                    node.col_offset + 1,
                    "%s() исполняет произвольный код из данных" % name,
                    call=name,
                )
            ]
        if name in ("yaml.load", "yaml.unsafe_load"):
            loader = keyword_value(node, "Loader")
            if loader is None or call_name(ast.Call(func=loader, args=[], keywords=[])) not in (
                "yaml.SafeLoader",
                "yaml.CSafeLoader",
            ):
                return [
                    self.make_finding(
                        context,
                        node.lineno,
                        node.col_offset + 1,
                        "%s() без SafeLoader" % name,
                        call=name,
                    )
                ]
        return []


class BareExceptRule(PythonAstRule):
    """Перехват всех исключений, скрывающий ошибки."""

    rule_id = "PY005"
    title = "Перехват всех исключений"
    severity = "LOW"
    confidence = "HIGH"
    cwe = "CWE-396"
    description = (
        "except без типа (или except Exception: pass) скрывает ошибки: "
        "сбой безопасности выглядит как штатная работа."
    )

    CATCH_ALL = ("Exception", "BaseException", "StandardError")

    def on_ExceptHandler(self, node: ast.ExceptHandler, context: FileContext) -> List[Finding]:
        """Помечается только перехват всех исключений: except: или except Exception/BaseException.

        Перехват конкретного типа (except tk.TclError: pass) — это осознанное решение
        разработчика, а не сокрытие ошибок, поэтому находкой не считается.
        """
        silent = len(node.body) == 1 and isinstance(node.body[0], ast.Pass)
        if node.type is None:
            kind = "except:"
        elif silent and isinstance(node.type, ast.Name) and node.type.id in self.CATCH_ALL:
            kind = "except %s: pass" % node.type.id
        else:
            # except Exception as e: с обработкой (лог, возврат значения) — не находка:
            # перехват широкий, но ошибка не теряется.
            return []
        return [
            self.make_finding(
                context,
                node.lineno,
                node.col_offset + 1,
                "Глушится любое исключение (%s)" % kind,
                handler=kind,
            )
        ]


PYTHON_AST_RULES = (
    SqlInjectionRule,
    EvalExecRule,
    SubprocessShellRule,
    UnsafeDeserializationRule,
    BareExceptRule,
)

__all__ = [
    "SqlInjectionRule",
    "EvalExecRule",
    "SubprocessShellRule",
    "UnsafeDeserializationRule",
    "BareExceptRule",
    "PYTHON_AST_RULES",
]
