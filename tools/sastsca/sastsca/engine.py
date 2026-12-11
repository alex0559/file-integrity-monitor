# -*- coding: utf-8 -*-
"""Движок SAST: применение правил к файлам, подавления, фильтрация, статистика.

Класс ScanEngine связывает walker (какие файлы читать), реестр правил (что искать)
и модели (как хранить результат). Каждое правило получает FileContext и возвращает
находки; движок убирает дубликаты, применяет подавления в коде и порог важности.
"""

from __future__ import annotations

import os
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Sequence, Tuple

from . import __version__
from .config import CACHE_DIR_NAME, Config
from .models import Finding, ScanReport, severity_rank
from .rules import FileContext, Rule, select_rules
from .walker import walk

# Маркеры подавления в коде: # nosec, # sast-ignore, // sast-ignore: PY001
SUPPRESS_MARKERS = ("nosec", "sast-ignore", "sastsca-ignore")
_SUPPRESS_RE = re.compile(
    r"(?:nosec|sast-ignore|sastsca-ignore)\b[^\w]*(?P<ids>[A-Z]{2}\d{3}(?:[,\s]+[A-Z]{2}\d{3})*)?",
    re.IGNORECASE,
)


@dataclass
class Suppression:
    """Подавление находки маркером в строке кода."""

    file: str
    line: int
    rule_ids: Tuple[str, ...]

    def covers(self, finding: Finding) -> bool:
        if finding.file != self.file:
            return False
        if finding.line != self.line:
            return False
        if not self.rule_ids:
            return True
        return finding.rule_id.upper() in self.rule_ids


@dataclass
class ScanStats:
    """Счётчики прогона для отчёта и консоли."""

    files_scanned: int = 0
    files_skipped: int = 0
    rules_run: int = 0
    parse_errors: int = 0
    suppressed: int = 0
    below_threshold: int = 0
    by_rule: Dict[str, int] = field(default_factory=dict)
    by_language: Dict[str, int] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, object]:
        return {
            "files_scanned": self.files_scanned,
            "files_skipped": self.files_skipped,
            "rules_run": self.rules_run,
            "parse_errors": self.parse_errors,
            "suppressed": self.suppressed,
            "below_threshold": self.below_threshold,
            "by_rule": dict(sorted(self.by_rule.items())),
            "by_language": dict(sorted(self.by_language.items())),
        }


def parse_suppressions(path: Path, relative: str) -> List[Suppression]:
    """Ищет маркеры подавления в комментариях файла."""
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return []
    result: List[Suppression] = []
    for lineno, line in enumerate(text.splitlines(), start=1):
        match = _SUPPRESS_RE.search(line)
        if not match:
            continue
        ids_raw = match.group("ids") or ""
        ids = tuple(part.strip().upper() for part in re.split(r"[,\s]+", ids_raw) if part.strip())
        result.append(Suppression(file=relative, line=lineno, rule_ids=ids))
    return result


class ScanEngine:
    """Применяет набор правил к набору файлов и собирает отчёт."""

    def __init__(
        self,
        rules: Optional[Sequence[Rule]] = None,
        config: Optional[Config] = None,
    ) -> None:
        self.config = config or Config()
        if rules is None:
            rules = select_rules(self.config.enabled_rules, self.config.disabled_rules)
        self.rules: List[Rule] = list(rules)

    # --- чтение файлов ------------------------------------------------
    @staticmethod
    def _read(path: Path) -> Optional[str]:
        try:
            return path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            return None

    # --- основной проход ----------------------------------------------
    def scan(self, target: Path) -> ScanReport:
        target = Path(target).resolve()
        report = ScanReport(
            version=__version__,
            target=target.as_posix(),
            generated_at=_utc_now(),
            sca_status="pending" if self.config.sca.get("enabled", True) else "disabled",
        )
        stats = ScanStats(rules_run=len(self.rules))

        walk_result = walk(
            target,
            extensions=self.config.include_extensions,
            exclude=self.config.exclude + [CACHE_DIR_NAME],
            use_gitignore=self.config.use_gitignore,
            max_file_size=self.config.max_file_size,
        )
        stats.files_skipped = len(walk_result.skipped)

        findings: List[Finding] = []
        for path in walk_result.files:
            text = self._read(path)
            if text is None:
                stats.parse_errors += 1
                report.warnings.append("не удалось прочитать файл: %s" % path)
                continue
            relative = path.relative_to(target).as_posix()
            context = FileContext(path, relative, text)
            if context.language is None:
                continue
            stats.files_scanned += 1
            findings.extend(self._run_rules(context, report, stats))

        findings = self._apply_suppressions(target, findings, stats)
        filtered = [f for f in findings if f.rank >= severity_rank(self.config.min_severity)]
        stats.below_threshold = len(findings) - len(filtered)

        for finding in filtered:
            stats.by_rule[finding.rule_id] = stats.by_rule.get(finding.rule_id, 0) + 1
        report.findings = filtered
        report.stats = stats.to_dict()
        report.stats["suppressions_enabled"] = self.config.suppressions_enabled
        report.stats["min_severity"] = self.config.min_severity
        report.stats["fail_on"] = self.config.fail_on
        return report

    def _run_rules(
        self, context: FileContext, report: ScanReport, stats: ScanStats
    ) -> List[Finding]:
        findings: List[Finding] = []
        seen: set = set()
        language = context.language or "unknown"
        for rule in self.rules:
            if not rule.applies_to(context):
                continue
            try:
                produced = rule.check(context)
            except Exception as exc:  # правило не должно ронять прогон целиком
                report.warnings.append(
                    "правило %s не выполнено для %s: %s" % (rule.rule_id, context.relative, exc)
                )
                stats.parse_errors += 1
                continue
            for finding in produced:
                if finding.fingerprint in seen:
                    continue
                seen.add(finding.fingerprint)
                findings.append(finding)
                stats.by_language[language] = stats.by_language.get(language, 0) + 1
        return findings

    def _apply_suppressions(
        self, target: Path, findings: List[Finding], stats: ScanStats
    ) -> List[Finding]:
        if not self.config.suppressions_enabled or not findings:
            return findings
        ignores = {str(k).upper(): list(v or []) for k, v in self.config.rule_ignores.items()}
        suppressions: Dict[str, List[Suppression]] = {}
        for finding in findings:
            if finding.file in suppressions:
                continue
            suppressions[finding.file] = parse_suppressions(target / finding.file, finding.file)

        kept: List[Finding] = []
        for finding in findings:
            marks = suppressions.get(finding.file, [])
            if any(marker.covers(finding) for marker in marks):
                stats.suppressed += 1
                continue
            patterns = ignores.get(finding.rule_id.upper(), [])
            if any(pattern and pattern in finding.file for pattern in patterns):
                stats.suppressed += 1
                continue
            kept.append(finding)
        return kept


# --- вспомогательные функции -----------------------------------------
def _utc_now() -> str:
    """Время в ISO 8601 (UTC) без внешних зависимостей."""
    import datetime

    return datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0).isoformat()


def scan_path(target: Path, config: Optional[Config] = None) -> ScanReport:
    """Удобная функция для вызова из CLI и тестов."""
    return ScanEngine(config=config).scan(target)


def failed(findings: Iterable[Finding], fail_on: str) -> bool:
    """Есть ли находки не ниже порога --fail-on (код возврата 1)."""
    threshold = severity_rank(fail_on)
    return any(f.rank >= threshold for f in findings)


__all__ = [
    "ScanEngine",
    "ScanStats",
    "Suppression",
    "parse_suppressions",
    "scan_path",
    "failed",
    "SUPPRESS_MARKERS",
]
