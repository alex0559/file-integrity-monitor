# -*- coding: utf-8 -*-
"""Правила для JavaScript."""

from __future__ import annotations

from .rules import (
    JS_RULES,
    JsEvalRule,
    JsHardcodedSecretRule,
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
