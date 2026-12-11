# -*- coding: utf-8 -*-
"""Реестр правил SAST.

Правило = отдельный класс в модуле; реестр собирает их в один список и умеет
включать/выключать по конфигурации (.sastsca.yml: rules.enabled/disabled).
Новое правило достаточно добавить в кортеж ALL_RULE_CLASSES.
"""

from __future__ import annotations

from typing import Dict, List, Optional, Sequence, Type

from .base import LANG_JS, LANG_PYTHON, FileContext, PythonAstRule, RegexRule, Rule
from .js_rules.rules import JS_RULES
from .python_rules.ast_rules import PYTHON_AST_RULES
from .python_rules.regex_rules import PYTHON_REGEX_RULES

ALL_RULE_CLASSES: Sequence[Type[Rule]] = PYTHON_REGEX_RULES + PYTHON_AST_RULES + JS_RULES


def all_rules() -> List[Rule]:
    """Экземпляры всех правил в порядке объявления."""
    return [rule_cls() for rule_cls in ALL_RULE_CLASSES]


def rule_table() -> List[Dict[str, str]]:
    """Краткое описание правил для отчёта и README."""
    return [
        {
            "rule_id": rule.rule_id,
            "title": rule.title,
            "severity": rule.severity,
            "cwe": rule.cwe,
            "level": rule.level,
            "languages": ",".join(rule.languages) if rule.languages else "any",
        }
        for rule in all_rules()
    ]


def select_rules(
    enabled: Optional[Sequence[str]] = None,
    disabled: Optional[Sequence[str]] = None,
) -> List[Rule]:
    """Возвращает правила с учётом списков включения и отключения.

    Пустой enabled означает «все правила». disabled применяется после enabled
    и имеет приоритет — так в конфигурации можно точечно глушить шум.
    """
    enabled_ids = {str(item).strip().upper() for item in (enabled or []) if str(item).strip()}
    disabled_ids = {str(item).strip().upper() for item in (disabled or []) if str(item).strip()}
    selected: List[Rule] = []
    for rule in all_rules():
        if enabled_ids and rule.rule_id.upper() not in enabled_ids:
            continue
        if rule.rule_id.upper() in disabled_ids:
            continue
        selected.append(rule)
    return selected


__all__ = [
    "Rule",
    "RegexRule",
    "PythonAstRule",
    "FileContext",
    "LANG_PYTHON",
    "LANG_JS",
    "ALL_RULE_CLASSES",
    "all_rules",
    "rule_table",
    "select_rules",
]
