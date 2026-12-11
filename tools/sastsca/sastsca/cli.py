# -*- coding: utf-8 -*-
"""Командная строка sastsca.

Команды:
  sastsca scan --path <dir> --format json|md [--fail-on high] [--output FILE]
  sastsca rules

Коды возврата (п. 2.1 задания):
  0 — находок выше порога нет;
  1 — есть находки не ниже порога --fail-on;
  2 — ошибка выполнения (неверный путь, сломанный конфиг, нечитаемый манифест).
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path
from typing import Dict, List, Optional, Sequence

from . import __version__
from .config import Config, ConfigError
from .engine import ScanEngine, failed
from .models import SEVERITIES, Dependency, ScanReport
from .parsers import parse_manifests
from .reporters import json_reporter, md_reporter
from .rules import rule_table
from .sca import ScaScanner

EXIT_OK = 0
EXIT_FINDINGS = 1
EXIT_ERROR = 2

FORMATS = ("json", "md")
SEVERITY_CHOICES = [name.lower() for name in SEVERITIES]


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="sastsca",
        description="Статический анализ кода (SAST) и зависимостей (SCA).",
    )
    parser.add_argument("--version", action="version", version="sastsca %s" % __version__)
    subparsers = parser.add_subparsers(dest="command")

    scan = subparsers.add_parser("scan", help="проверить проект")
    scan.add_argument("--path", default=".", help="каталог проекта (по умолчанию текущий)")
    scan.add_argument("--format", default="md", choices=FORMATS, help="формат отчёта")
    scan.add_argument("--fail-on", default=None, choices=SEVERITY_CHOICES,
                      help="порог для кода возврата 1")
    scan.add_argument("--min-severity", default=None, choices=SEVERITY_CHOICES,
                      help="минимальный уровень находок в отчёте")
    scan.add_argument("--output", default=None, help="записать отчёт в файл вместо stdout")
    scan.add_argument("--config", default=None, help="явный путь к .sastsca.yml")
    scan.add_argument("--no-sca", action="store_true", help="только SAST, без зависимостей")
    scan.add_argument("--no-sca-network", action="store_true",
                      help="SCA только по локальным данным, без запросов в OSV")

    subparsers.add_parser("rules", help="список правил")
    return parser


def _apply_overrides(config: Config, args: argparse.Namespace) -> Config:
    """Флаги CLI имеют приоритет над файлом конфигурации."""
    if getattr(args, "fail_on", None):
        config.data["fail_on"] = args.fail_on.upper()
    if getattr(args, "min_severity", None):
        config.data["min_severity"] = args.min_severity.upper()
    if getattr(args, "no_sca", False):
        config.data.setdefault("sca", {})["enabled"] = False
    if getattr(args, "no_sca_network", False):
        config.data.setdefault("sca", {})["online"] = False
    return config


def _collect_dependencies(manifests: Dict[str, List[Dependency]]) -> List[Dependency]:
    """Разворачивает словарь манифестов в плоский список зависимостей."""
    dependencies: List[Dependency] = []
    seen = set()
    for source in sorted(manifests):
        for dep in manifests[source]:
            key = (dep.ecosystem.lower(), dep.name.lower(), dep.version, source)
            if key in seen:
                continue
            seen.add(key)
            dependencies.append(dep)
    return dependencies


def _run_sca(target: Path, report: ScanReport, config: Config) -> None:
    """Добавляет SCA-находки в отчёт."""
    sca_config = config.sca
    if not sca_config.get("enabled", True):
        report.sca_status = "disabled"
        return
    try:
        manifests = parse_manifests(target)
    except (OSError, ValueError) as exc:
        report.sca_status = "error"
        report.warnings.append("не удалось прочитать манифесты зависимостей: %s" % exc)
        return

    report.stats["manifests"] = sorted(manifests.keys())
    dependencies = _collect_dependencies(manifests)
    scanner = ScaScanner(target, sca_config)
    result = scanner.scan(dependencies)
    report.dependencies = result.dependencies
    report.findings.extend(result.findings)
    report.sca_status = result.status
    report.warnings.extend(result.warnings)
    report.stats["sca_queried"] = result.queried
    report.stats["sca_cached"] = result.cached


def _render(report: ScanReport, fmt: str) -> str:
    if fmt == "json":
        return json_reporter.render(report)
    return md_reporter.render(report)


def _print_summary(report: ScanReport, fail_on: str) -> None:
    counts = report.count_by_severity()
    print(
        "sastsca: файлов %s, находок %d (critical %d, high %d, medium %d, low %d), "
        "зависимостей %d, SCA: %s"
        % (
            report.stats.get("files_scanned", 0),
            len(report.findings),
            counts["CRITICAL"],
            counts["HIGH"],
            counts["MEDIUM"],
            counts["LOW"],
            len(report.dependencies),
            report.sca_status,
        ),
        file=sys.stderr,
    )
    print("sastsca: порог падения --fail-on %s" % fail_on.lower(), file=sys.stderr)


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(list(argv) if argv is not None else None)

    if args.command is None:
        parser.print_help()
        return EXIT_OK

    if args.command == "rules":
        for rule in rule_table():
            print(
                "%-6s %-8s %-9s %-9s %-18s %s"
                % (
                    rule["rule_id"],
                    rule["level"],
                    rule["severity"],
                    rule["languages"],
                    rule["cwe"] or "-",
                    rule["title"],
                )
            )
        return EXIT_OK

    target = Path(args.path)
    if not target.exists():
        print("sastsca: путь не существует: %s" % target, file=sys.stderr)
        return EXIT_ERROR
    if not target.is_dir():
        print("sastsca: путь не является каталогом: %s" % target, file=sys.stderr)
        return EXIT_ERROR

    try:
        config = Config.load(target, Path(args.config) if args.config else None)
    except (ConfigError, OSError) as exc:
        print("sastsca: ошибка конфигурации: %s" % exc, file=sys.stderr)
        return EXIT_ERROR

    config = _apply_overrides(config, args)

    try:
        report = ScanEngine(config=config).scan(target)
        _run_sca(target, report, config)
    except (FileNotFoundError, NotADirectoryError) as exc:
        print("sastsca: %s" % exc, file=sys.stderr)
        return EXIT_ERROR
    except (ConfigError, OSError) as exc:
        print("sastsca: ошибка выполнения: %s" % exc, file=sys.stderr)
        return EXIT_ERROR

    rendered = _render(report, args.format)
    if not rendered.endswith("\n"):
        rendered += "\n"

    if args.output:
        destination = Path(args.output)
        try:
            destination.parent.mkdir(parents=True, exist_ok=True)
            destination.write_text(rendered, encoding="utf-8")
        except OSError as exc:
            print("sastsca: не удалось записать отчёт: %s" % exc, file=sys.stderr)
            return EXIT_ERROR
    else:
        sys.stdout.write(rendered)

    _print_summary(report, config.fail_on)
    for warning in report.warnings:
        print("sastsca: предупреждение: %s" % warning, file=sys.stderr)

    return EXIT_FINDINGS if failed(report.findings, config.fail_on) else EXIT_OK


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
