"""core/version.py — вывод версий ПО (п. 5)."""

from __future__ import annotations

from typing import Dict, TYPE_CHECKING

if TYPE_CHECKING:
    from core.config_manager import ConfigManager

__version__ = "1.0.0"
__build_date__ = "2025-03-22 14:32:00"
__app_name__ = "File Integrity Monitor"


def get_version_info(config: "ConfigManager | None" = None) -> Dict[str, str]:
    if config:
        return {
            "name": config.get("app", "name", default=__app_name__),
            "version": config.get("app", "version", default=__version__),
            "build_date": config.get(
                "app", "build_date", default=__build_date__
            ),
        }
    return {
        "name": __app_name__,
        "version": __version__,
        "build_date": __build_date__,
    }


def format_version(config: "ConfigManager | None" = None) -> str:
    info = get_version_info(config)
    return (
        f"{info['name']}\n"
        f"Версия ПО: {info['version']}\n"
        f"Дата сборки: {info['build_date']}"
    )