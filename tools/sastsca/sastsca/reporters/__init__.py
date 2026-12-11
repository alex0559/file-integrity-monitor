# -*- coding: utf-8 -*-
"""Репортеры: один модуль на формат отчёта.

Отчёт строится из модели ScanReport, поэтому новый формат (SARIF, HTML)
добавляется отдельным модулем с функцией render(report) -> str.
"""

from __future__ import annotations

from typing import Dict

from . import json_reporter, md_reporter

REPORTERS: Dict[str, object] = {
    "json": json_reporter,
    "md": md_reporter,
}


def render(report, fmt: str = "md", **kwargs) -> str:
    """Рендер отчёта выбранным форматом."""
    module = REPORTERS.get(str(fmt).lower())
    if module is None:
        raise ValueError("неизвестный формат отчёта: %s (доступны: %s)" % (fmt, ", ".join(sorted(REPORTERS))))
    return module.render(report, **kwargs)


__all__ = ["REPORTERS", "render", "json_reporter", "md_reporter"]
