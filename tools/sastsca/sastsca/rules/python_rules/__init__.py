# -*- coding: utf-8 -*-
"""Правила для Python: regex-уровень и AST-уровень."""

from __future__ import annotations

from .ast_rules import (
    PYTHON_AST_RULES,
    BareExceptRule,
    EvalExecRule,
    SqlInjectionRule,
    SubprocessShellRule,
    UnsafeDeserializationRule,
)
from .regex_rules import PYTHON_REGEX_RULES, HardcodedSecretRule, WeakCryptoRule

PYTHON_RULES = PYTHON_REGEX_RULES + PYTHON_AST_RULES

__all__ = [
    "HardcodedSecretRule",
    "WeakCryptoRule",
    "SqlInjectionRule",
    "EvalExecRule",
    "SubprocessShellRule",
    "UnsafeDeserializationRule",
    "BareExceptRule",
    "PYTHON_REGEX_RULES",
    "PYTHON_AST_RULES",
    "PYTHON_RULES",
]
