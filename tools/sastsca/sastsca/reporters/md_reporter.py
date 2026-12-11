# -*- coding: utf-8 -*-
"""Markdown-отчёт для человека: сводка, SAST-находки, SCA-зависимости, ограничения."""

from __future__ import annotations

from pathlib import Path
from typing import Dict, List, Sequence

from ..models import SEVERITIES, SEVERITY_RU, Finding, ScanReport


def _escape_cell(text: str) -> str:
    """Строка внутри таблицы Markdown не должна ломать разметку."""
    return str(text).replace("|", "\\|").replace("\n", " ").strip()


def _code_block(text: str, language: str = "") -> List[str]:
    return ["```" + language, text.rstrip(), "```"]


def _summary_table(report: ScanReport) -> List[str]:
    counts = report.count_by_severity()
    lines = ["| Уровень | Количество |", "| --- | ---: |"]
    for name in reversed(SEVERITIES):
        lines.append("| %s (%s) | %d |" % (SEVERITY_RU[name], name, counts[name]))
    lines.append("| **Всего** | **%d** |" % len(report.findings))
    return lines


def _finding_section(finding: Finding, index: int) -> List[str]:
    location = "%s:%d:%d" % (finding.file, finding.line, finding.column)
    lines = [
        "#### %d. [%s] %s" % (index, finding.severity, finding.title),
        "",
        "- Правило: `%s` (уровень анализа: %s)" % (finding.rule_id, finding.level or "n/a"),
        "- Место: `%s`" % location,
        "- Категория: %s%s" % (
            finding.cwe or "—",
            "" if not finding.cwe else " (CWE)",
        ),
        "- Достоверность: %s" % finding.confidence,
    ]
    if finding.category == "SCA":
        extra = finding.extra or {}
        if extra.get("vulnerability_id"):
            lines.append("- Уязвимость: `%s`" % extra["vulnerability_id"])
        if extra.get("version"):
            lines.append("- Установленная версия: `%s`" % extra["version"])
        lines.append("- Рекомендация: %s" % (extra.get("recommendation") or "—"))
    lines.append("- Описание: %s" % finding.message)
    if finding.snippet:
        lines.extend(["", "```", finding.snippet, "```"])
    lines.append("")
    return lines


def render(report: ScanReport, max_findings: int = 200) -> str:
    """Строит Markdown-отчёт целиком из модели отчёта."""
    counts = report.count_by_severity()
    lines: List[str] = [
        "# Отчёт SAST/SCA",
        "",
        "- Инструмент: `%s %s`" % (report.tool, report.version or "dev"),
        "- Проект: `%s`" % report.target,
        "- Время: %s" % (report.generated_at or "—"),
        "- Статус SCA: `%s`" % report.sca_status,
        "",
        "## Сводка",
        "",
    ]
    lines.extend(_summary_table(report))
    lines.extend(["", "Проверено файлов: %s, правил: %s, зависимостей: %d." % (
        report.stats.get("files_scanned", 0),
        report.stats.get("rules_run", 0),
        len(report.dependencies),
    ), ""])

    if report.stats.get("by_rule"):
        lines.extend(["| Правило | Находок |", "| --- | ---: |"])
        for rule_id, count in report.stats["by_rule"].items():
            lines.append("| `%s` | %d |" % (rule_id, count))
        lines.append("")

    sast = [f for f in report.sorted_findings() if f.category == "SAST"]
    sca = [f for f in report.sorted_findings() if f.category == "SCA"]

    lines.extend(["## SAST: находки в коде", ""])
    if not sast:
        lines.extend(["Находок нет.", ""])
    else:
        lines.extend(["| № | Уровень | Правило | CWE | Файл | Строка |", "| ---: | --- | --- | --- | --- | ---: |"])
        for index, finding in enumerate(sast[:max_findings], start=1):
            lines.append(
                "| %d | %s | `%s` | %s | `%s` | %d |"
                % (
                    index,
                    finding.severity,
                    finding.rule_id,
                    _escape_cell(finding.cwe or "—"),
                    _escape_cell(finding.file),
                    finding.line,
                )
            )
        lines.append("")
        for index, finding in enumerate(sast[:max_findings], start=1):
            lines.extend(_finding_section(finding, index))
        if len(sast) > max_findings:
            lines.extend(["Показаны первые %d из %d находок." % (max_findings, len(sast)), ""])

    lines.extend(["## SCA: уязвимые зависимости", ""])
    if not sca:
        lines.extend(["Уязвимых зависимостей не найдено.", ""])
    else:
        lines.extend([
            "| Пакет | Версия | Уязвимость | Уровень | Безопасная версия | CWE |",
            "| --- | --- | --- | --- | --- | --- |",
        ])
        for finding in sca:
            extra = finding.extra or {}
            lines.append(
                "| `%s` | %s | `%s` | %s | %s | %s |"
                % (
                    _escape_cell(extra.get("package") or ""),
                    _escape_cell(extra.get("version") or "—"),
                    _escape_cell(extra.get("vulnerability_id") or ""),
                    finding.severity,
                    _escape_cell(extra.get("fixed_version") or "—"),
                    _escape_cell(finding.cwe or "—"),
                )
            )
        lines.append("")

    if report.dependencies:
        lines.extend(["## Проверенные зависимости", ""])
        lines.extend(["| Пакет | Версия | Экосистема | Источник |", "| --- | --- | --- | --- |"])
        for dep in report.dependencies:
            lines.append(
                "| `%s` | %s | %s | `%s` |"
                % (
                    _escape_cell(dep.name),
                    _escape_cell(dep.version or dep.specifier or "—"),
                    dep.ecosystem,
                    _escape_cell(dep.source),
                )
            )
        lines.append("")

    if report.warnings:
        lines.extend(["## Предупреждения", ""])
        for warning in report.warnings:
            lines.append("- %s" % warning)
        lines.append("")

    lines.extend([
        "## Как читать отчёт",
        "",
        "- SAST-находки с уровнем `regex` — шаблонные срабатывания: их нужно проверять вручную.",
        "- Находки с уровнем `ast` учитывают структуру кода, поэтому ложных срабатываний меньше.",
        "- Подавить находку: комментарий `# nosec PY001` в той же строке или секция `rules.ignore` в `.sastsca.yml`.",
        "",
    ])
    return "\n".join(lines).rstrip() + "\n"


def write(report: ScanReport, destination: Path, max_findings: int = 200) -> Path:
    destination = Path(destination)
    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_text(render(report, max_findings=max_findings), encoding="utf-8")
    return destination


__all__ = ["render", "write"]
