# -*- coding: utf-8 -*-
"""JSON-отчёт: машиночитаемый формат для CI и интеграций."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict

from ..models import ScanReport


def render(report: ScanReport) -> str:
    """Сериализует отчёт в JSON (UTF-8, отступ 2, без ASCII-экранирования)."""
    return json.dumps(report.to_dict(), ensure_ascii=False, indent=2)


def write(report: ScanReport, destination: Path) -> Path:
    destination = Path(destination)
    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_text(render(report) + "\n", encoding="utf-8")
    return destination


def summary_line(report: ScanReport) -> str:
    counts = report.count_by_severity()
    return "total=%d critical=%d high=%d medium=%d low=%d" % (
        len(report.findings),
        counts["CRITICAL"],
        counts["HIGH"],
        counts["MEDIUM"],
        counts["LOW"],
    )


def payload(report: ScanReport) -> Dict[str, Any]:
    return report.to_dict()


__all__ = ["render", "write", "summary_line", "payload"]
