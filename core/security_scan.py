# -*- coding: utf-8 -*-
"""Точка входа приложения в SAST/SCA-анализатор ``tools/sastsca``.

Модуль — часть приложения, а не анализатора: он связывает штатные сервисы
``proga`` (журнал ИБ ``SecurityLogger``, модели SBOM ``core.updater.models``)
с результатами скана. GUI и остальной код приложения о нём не знают, поэтому
появление ``tools/sastsca`` не меняет их поведение.

Использование (интерактивно или из скрипта):

    from core.config_manager import ConfigManager
    from core.database import Database
    from core.logger import SecurityLogger
    from core.security_scan import scan_project

    cfg = ConfigManager()
    log = SecurityLogger(cfg, Database())
    result = scan_project(logger=log)
    print(result.report.target, len(result.report.findings))

Анализатор подключается лениво: если каталог ``tools/sastsca`` отсутствует,
поднимается ``SecurityScanError``, и приложение работает как раньше.
"""

from __future__ import annotations

import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any, List, Optional

__all__ = ["SecurityScanError", "ScanOutcome", "sastsca_available", "scan_project"]


class SecurityScanError(RuntimeError):
    """Анализатор недоступен или завершился ошибкой."""


def _tools_dir() -> Path:
    """Каталог ``tools/sastsca`` рядом с корнем приложения."""
    from core.paths import project_root

    return Path(project_root()) / "tools" / "sastsca"


def sastsca_available() -> bool:
    """Есть ли анализатор в поставке (каталог и пакет на месте)."""
    tools = _tools_dir()
    return (tools / "sastsca" / "__init__.py").is_file()


def _default_config_path() -> Optional[Path]:
    """Ищет проектный ``.sastsca.yml``: сначала корень приложения, затем ``tools/sastsca``.

    ``Config.load`` умеет искать конфиг только вверх по дереву от точки старта,
    поэтому конфиг самого анализатора (он лежит внутри ``tools/sastsca``)
    находится только при явном указании. Здесь повторяем порядок,
    который использует CLI: конфиг проекта — приоритетнее.
    """
    from core.paths import project_root

    root = Path(project_root())
    for candidate in (root / ".sastsca.yml", root / "tools" / "sastsca" / ".sastsca.yml"):
        if candidate.is_file():
            return candidate
    return None


def _import_analyzer() -> Any:
    if not sastsca_available():
        raise SecurityScanError("анализатор не найден: %s" % _tools_dir())
    tools = str(_tools_dir())
    if tools not in sys.path:
        sys.path.insert(0, tools)
    try:
        import sastsca.engine as engine_mod  # type: ignore
        import sastsca.app_bridge as bridge_mod  # type: ignore
        from sastsca.config import Config  # type: ignore
    except Exception as exc:  # pragma: no cover - зависит от поставки
        raise SecurityScanError("не удалось загрузить sastsca: %s" % exc) from exc
    return engine_mod, bridge_mod, Config


@dataclass
class ScanOutcome:
    """Результат скана в терминах приложения."""

    report: Any
    sbom: Any
    logged: bool
    findings: List[Any]


def scan_project(
    target: Optional[Path] = None,
    *,
    logger: Any = None,
    config_path: Optional[Path] = None,
    with_sca: bool = True,
    log_result: bool = True,
) -> ScanOutcome:
    """Прогоняет анализ каталога проекта и возвращает итог.

    ``logger`` — экземпляр ``core.logger.SecurityLogger``; если он передан,
    запись о скане уходит в штатный журнал ИБ через ``app_bridge.log_scan_result``.
    Второго журнала и второй модели SBOM не создаётся.
    """
    engine_mod, bridge_mod, config_cls = _import_analyzer()
    from core.paths import project_root

    root = Path(project_root())
    scan_target = Path(target) if target is not None else root
    if not scan_target.exists():
        raise SecurityScanError("путь не существует: %s" % scan_target)

    try:
        # Явный путь важнее; иначе берём проектный конфиг, чтобы скан из GUI
        # учитывал те же исключения и подавления, что и запуск через CLI.
        resolved_config = Path(config_path) if config_path else _default_config_path()
        config = config_cls.load(root, resolved_config)
        report = engine_mod.ScanEngine(config=config).scan(scan_target)
    except Exception as exc:
        raise SecurityScanError("ошибка анализа: %s" % exc) from exc

    if with_sca:
        # Штатная сборка SCA анализатора: манифесты + OSV.
        from sastsca.cli import _run_sca  # type: ignore

        _run_sca(scan_target, report, config)
    else:
        # SCA выключен, но состав зависимостей всё равно нужен
        # для SBOM: читаем манифесты теми же парсерами анализатора.
        from sastsca.parsers import parse_manifests  # type: ignore

        manifests = parse_manifests(scan_target)
        report.stats["manifests"] = sorted(manifests.keys())
        report.dependencies = [
            dep for source in sorted(manifests) for dep in manifests[source]
        ]
        report.sca_status = "disabled"

    sbom = bridge_mod.build_sbom_report(report, app_version=getattr(report, "version", ""))
    logged = False
    if log_result and logger is not None:
        bridge_mod.log_scan_result(report, logger, target=scan_target)
        logged = True
    return ScanOutcome(report=report, sbom=sbom, logged=logged, findings=list(report.findings))
