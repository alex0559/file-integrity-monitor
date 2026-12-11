# -*- coding: utf-8 -*-
"""Модели данных анализатора: находка, зависимость, отчёт."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

# Уровни критичности по возрастанию (п. 1.5 задания).
SEVERITIES = ("LOW", "MEDIUM", "HIGH", "CRITICAL")
SEVERITY_RANK = {name: idx for idx, name in enumerate(SEVERITIES)}
SEVERITY_RU = {
    "LOW": "Низкий",
    "MEDIUM": "Средний",
    "HIGH": "Высокий",
    "CRITICAL": "Критический",
}


def normalize_severity(value: Optional[str]) -> str:
    """Приводит внешнее значение к одному из четырёх уровней."""
    if not value:
        return "MEDIUM"
    key = str(value).strip().upper()
    aliases = {
        "MODERATE": "MEDIUM",
        "MODERATE_SEVERITY": "MEDIUM",
        "IMPORTANT": "HIGH",
        "SEVERE": "HIGH",
        "INFO": "LOW",
        "UNKNOWN": "MEDIUM",
    }
    key = aliases.get(key, key)
    return key if key in SEVERITY_RANK else "MEDIUM"


def severity_rank(value: str) -> int:
    return SEVERITY_RANK.get(normalize_severity(value), SEVERITY_RANK["MEDIUM"])


@dataclass(frozen=True)
class Dependency:
    """Прямая зависимость проекта, найденная в манифесте."""

    name: str
    ecosystem: str
    version: Optional[str] = None
    specifier: str = ""
    source: str = ""
    line: int = 0

    def to_dict(self) -> Dict[str, Any]:
        return {
            "name": self.name,
            "version": self.version,
            "specifier": self.specifier,
            "ecosystem": self.ecosystem,
            "source": self.source,
            "line": self.line,
        }


@dataclass
class Finding:
    """Одна находка. Обязательные поля заданы п. 2.1 (формат находки)."""

    rule_id: str
    title: str
    severity: str
    file: str
    line: int
    column: int
    message: str
    snippet: str = ""
    confidence: str = "MEDIUM"
    category: str = "SAST"
    cwe: str = ""
    level: str = ""
    extra: Dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        self.severity = normalize_severity(self.severity)
        self.confidence = normalize_severity(self.confidence)

    @property
    def rank(self) -> int:
        return severity_rank(self.severity)

    @property
    def fingerprint(self) -> str:
        return "%s:%s:%s:%s" % (self.rule_id, self.file, self.line, self.column)

    def to_dict(self) -> Dict[str, Any]:
        data: Dict[str, Any] = {
            "rule_id": self.rule_id,
            "title": self.title,
            "severity": self.severity,
            "confidence": self.confidence,
            "category": self.category,
            "cwe": self.cwe,
            "level": self.level,
            "file": self.file,
            "line": self.line,
            "column": self.column,
            "message": self.message,
            "snippet": self.snippet,
            "fingerprint": self.fingerprint,
        }
        if self.extra:
            data["extra"] = dict(self.extra)
        return data


@dataclass
class ScanReport:
    """Итог прогона: находки, зависимости и служебные сведения."""

    tool: str = "sastsca"
    version: str = ""
    target: str = ""
    generated_at: str = ""
    findings: List[Finding] = field(default_factory=list)
    dependencies: List[Dependency] = field(default_factory=list)
    warnings: List[str] = field(default_factory=list)
    stats: Dict[str, Any] = field(default_factory=dict)
    sca_status: str = "disabled"

    def sorted_findings(self) -> List[Finding]:
        return sorted(
            self.findings,
            key=lambda f: (-f.rank, f.file, f.line, f.column, f.rule_id),
        )

    def count_by_severity(self) -> Dict[str, int]:
        counts = {name: 0 for name in SEVERITIES}
        for finding in self.findings:
            counts[finding.severity] += 1
        return counts

    def max_severity(self) -> Optional[str]:
        if not self.findings:
            return None
        return max((f.severity for f in self.findings), key=severity_rank)

    def to_dict(self) -> Dict[str, Any]:
        counts = self.count_by_severity()
        return {
            "schema_version": "1.0",
            "tool": self.tool,
            "version": self.version,
            "target": self.target,
            "generated_at": self.generated_at,
            "sca_status": self.sca_status,
            "summary": {
                "total": len(self.findings),
                "by_severity": counts,
                "max_severity": self.max_severity(),
                "dependencies": len(self.dependencies),
                "sca_findings": sum(1 for f in self.findings if f.category == "SCA"),
                "sast_findings": sum(1 for f in self.findings if f.category == "SAST"),
            },
            "stats": dict(self.stats),
            "warnings": list(self.warnings),
            "findings": [f.to_dict() for f in self.sorted_findings()],
            "dependencies": [d.to_dict() for d in self.dependencies],
        }
