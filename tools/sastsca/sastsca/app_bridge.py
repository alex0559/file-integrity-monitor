# -*- coding: utf-8 -*-
"""Мост между анализатором ``sastsca`` и уже существующими классами приложения ``proga``.

Зачем модуль нужен
------------------
Анализатор — отдельная утилита со своим ``pyproject.toml``, но живёт он внутри
проекта и обязан *переиспользовать* готовые классы приложения, а не заводить их
копии. Здесь собраны ровно те точки соприкосновения:

* ``core.updater.models.SbomComponent`` / ``SbomReport`` — модель состава
  поставки, которую уже умеет рисовать GUI (``IntegrityGUI._fill_sbom_tree``).
  Из результатов сканирования собирается такой же отчёт, поэтому окно SBOM
  приложения показывает найденные зависимости без единой правки GUI;
* ``core.logger.SecurityLogger`` — штатный журнал ИБ. Результаты скана пишутся
  его методом ``log()``; собственного логгера анализатор не создаёт;
* ``core.paths.project_root()`` — тот же способ определить корень проекта, что
  и во всём приложении (работает и из исходников, и из сборки PyInstaller).

Импорты намеренно ленивые (внутри функций): пакет ``sastsca`` остаётся
самостоятельным и запускается без проекта ``proga`` — тогда мост просто
поднимает ``AppBridgeError``. Обратной зависимости нет: приложение о
``sastsca`` ничего не знает.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional

__all__ = [
    "AppBridgeError",
    "proga_root",
    "dependencies_to_components",
    "build_sbom_report",
    "log_scan_result",
]


class AppBridgeError(RuntimeError):
    """Классы приложения недоступны: ``sastsca`` запущен вне проекта ``proga``."""


def proga_root() -> Path:
    """Корень приложения через ``core.paths.project_root()`` (без дублирования логики)."""
    try:
        from core.paths import project_root  # type: ignore
    except Exception as exc:  # pragma: no cover - зависит от способа запуска
        raise AppBridgeError(
            "не удалось импортировать core.paths: %s (запускайте из корня proga)" % exc
        ) from exc
    return Path(project_root())


def _sbom_classes():
    try:
        from core.updater.models import SbomComponent, SbomReport  # type: ignore
    except Exception as exc:  # pragma: no cover
        raise AppBridgeError(
            "не удалось импортировать core.updater.models: %s" % exc
        ) from exc
    return SbomReport, SbomComponent


def dependencies_to_components(dependencies: Iterable[Any]) -> List[Any]:
    """``Dependency`` анализатора -> ``SbomComponent`` приложения (без новых моделей)."""
    _, component_cls = _sbom_classes()
    components = []
    seen = set()
    for dep in dependencies:
        name = str(getattr(dep, "name", "") or "")
        version = str(getattr(dep, "version", "") or "")
        if not name:
            continue
        key = (name.lower(), version)
        if key in seen:
            continue
        seen.add(key)
        purl = "pkg:%s/%s@%s" % (
            str(getattr(dep, "ecosystem", "") or "generic").lower(),
            name,
            version or "unknown",
        )
        components.append(
            component_cls(
                name=name,
                version=version or "unknown",
                type="library",
                purl=purl,
                sha256="",
            )
        )
    return components


def build_sbom_report(
    report: Any,
    app_name: str = "sastsca",
    app_version: str = "",
) -> Any:
    """``ScanReport`` анализатора -> ``SbomReport`` приложения.

    Отчёт заполняется так, чтобы его отрисовал существующий
    ``IntegrityGUI._fill_sbom_tree``: ``components`` — проверенные зависимости,
    ``notes`` — предупреждения и статус SCA.
    """
    sbom_report_cls, _ = _sbom_classes()
    dependencies = list(getattr(report, "dependencies", []) or [])
    components = dependencies_to_components(dependencies)
    vulnerable = {
        str((getattr(f, "extra", {}) or {}).get("package", "")).lower()
        for f in (getattr(report, "findings", []) or [])
        if str(getattr(f, "rule_id", "")).startswith("SCA")
    }
    notes = list(getattr(report, "warnings", []) or [])
    notes.append("SCA: %s" % (getattr(report, "sca_status", "unknown"),))
    if vulnerable - {""}:
        notes.append(
            "уязвимые пакеты: %s" % ", ".join(sorted(vulnerable - {""}))
        )
    return sbom_report_cls(
        ok=not (vulnerable - {""}),
        notes=notes,
        bom_format="CycloneDX",
        spec_version="1.5",
        app_name=app_name,
        app_version=app_version,
        component_count=len(components),
        files_checked=int((getattr(report, "stats", {}) or {}).get("files_scanned", 0) or 0),
        hash_ok=False,
        libraries=components,
        components=components,
    )


def log_scan_result(
    report: Any,
    logger: Any,
    *,
    target: Optional[Path] = None,
    category: str = "sast",
) -> Dict[str, Any]:
    """Пишет итог скана в штатный ``SecurityLogger`` приложения (``log()``).

    Возвращает словарь с тем, что было залогировано — чтобы вызывающая сторона
    могла проверить факт записи без чтения файла журнала.
    """
    if logger is None or not hasattr(logger, "log"):
        raise AppBridgeError("logger не похож на core.logger.SecurityLogger: нет метода log()")

    counts = {}
    try:
        counts = dict(report.count_by_severity())
    except Exception:  # pragma: no cover - отчёт другого типа
        counts = {}
    failed = any(
        str(getattr(f, "severity", "")).upper() in ("CRITICAL", "HIGH")
        for f in (getattr(report, "findings", []) or [])
    )
    description = "SAST/SCA: %s — находок %d (critical %d, high %d, medium %d, low %d), SCA: %s" % (
        target or getattr(report, "target", "."),
        len(getattr(report, "findings", []) or []),
        counts.get("CRITICAL", 0),
        counts.get("HIGH", 0),
        counts.get("MEDIUM", 0),
        counts.get("LOW", 0),
        getattr(report, "sca_status", "unknown"),
    )
    logger.log(
        description,
        category=category,
        action="scan",
        level="warning" if failed else "info",
        status="failure" if failed else "success",
    )
    return {
        "description": description,
        "category": category,
        "status": "failure" if failed else "success",
        "has_high_or_critical": failed,
    }
