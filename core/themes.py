# -*- coding: utf-8 -*-
"""Темы оформления, привязанные к версии поставки.

Базовая сборка остаётся серо-синей. Установленное обновление
перекрашивает фон, шапку и кнопки, чтобы смена версии была видна сразу.
"""

from __future__ import annotations

import re
from typing import Dict, Optional


def _parse(version: str) -> tuple:
    nums = [int(x) for x in re.findall(r"\d+", version or "0")[:3]]
    while len(nums) < 3:
        nums.append(0)
    return tuple(nums)


SLATE: Dict = {
    "id": "slate",
    "name": "Базовая",
    "banner_title": "Базовая поставка",
    "updated": False,
    "colors": {
        "bg": "#f5f7fb",
        "card": "#ffffff",
        "primary": "#4f46e5",
        "primary_hover": "#4338ca",
        "danger": "#dc2626",
        "danger_soft": "#fef2f2",
        "danger_soft_hover": "#fee2e2",
        "success": "#059669",
        "warning": "#d97706",
        "muted": "#64748b",
        "border": "#e2e8f0",
        "header_bg": "#0f172a",
        "header_fg": "#f8fafc",
        "header_muted": "#94a3b8",
        "header_user": "#c7d2fe",
        "header_chip": "#1e293b",
        "chip": "#eef2ff",
        "log_bg": "#f8fafc",
        "log_fg": "#0f172a",
        "hint": "#64748b",
        "tree_bg": "#ffffff",
        "tree_fg": "#0f172a",
        "tree_sel": "#e0e7ff",
        "tree_sel_fg": "#312e81",
        "heading_bg": "#f8fafc",
        "heading_fg": "#334155",
        "trough": "#e2e8f0",
        "banner_bg": "#eef2ff",
        "banner_fg": "#3730a3",
    },
}

EMERALD: Dict = {
    "id": "emerald",
    "name": "Изумруд",
    "banner_title": "Сборка 1.2 — Изумруд",
    "updated": True,
    "colors": {
        "bg": "#d1fae5",
        "card": "#ffffff",
        "primary": "#047857",
        "primary_hover": "#065f46",
        "danger": "#dc2626",
        "danger_soft": "#fef2f2",
        "danger_soft_hover": "#fee2e2",
        "success": "#15803d",
        "warning": "#d97706",
        "muted": "#047857",
        "border": "#a7f3d0",
        "header_bg": "#064e3b",
        "header_fg": "#ecfdf5",
        "header_muted": "#a7f3d0",
        "header_user": "#6ee7b7",
        "header_chip": "#065f46",
        "chip": "#d1fae5",
        "log_bg": "#f0fdf4",
        "log_fg": "#064e3b",
        "hint": "#047857",
        "tree_bg": "#ffffff",
        "tree_fg": "#064e3b",
        "tree_sel": "#a7f3d0",
        "tree_sel_fg": "#064e3b",
        "heading_bg": "#ecfdf5",
        "heading_fg": "#065f46",
        "trough": "#a7f3d0",
        "banner_bg": "#fbbf24",
        "banner_fg": "#1c1917",
    },
}

AMETHYST: Dict = {
    "id": "amethyst",
    "name": "Аметист",
    "banner_title": "Сборка 1.3 — Аметист",
    "updated": True,
    "colors": {
        "bg": "#ede9fe",
        "card": "#ffffff",
        "primary": "#6d28d9",
        "primary_hover": "#5b21b6",
        "danger": "#dc2626",
        "danger_soft": "#fef2f2",
        "danger_soft_hover": "#fee2e2",
        "success": "#16a34a",
        "warning": "#d97706",
        "muted": "#6d28d9",
        "border": "#ddd6fe",
        "header_bg": "#4c1d95",
        "header_fg": "#f5f3ff",
        "header_muted": "#ddd6fe",
        "header_user": "#e9d5ff",
        "header_chip": "#5b21b6",
        "chip": "#ede9fe",
        "log_bg": "#faf5ff",
        "log_fg": "#3b0764",
        "hint": "#6d28d9",
        "tree_bg": "#ffffff",
        "tree_fg": "#3b0764",
        "tree_sel": "#ddd6fe",
        "tree_sel_fg": "#4c1d95",
        "heading_bg": "#f5f3ff",
        "heading_fg": "#5b21b6",
        "trough": "#ddd6fe",
        "banner_bg": "#fde68a",
        "banner_fg": "#1e1b4b",
    },
}

_BY_ID = {t["id"]: t for t in (SLATE, EMERALD, AMETHYST)}


def theme_for_version(version: str) -> Dict:
    major, minor, _patch = _parse(version)
    if (major, minor) >= (1, 3):
        return AMETHYST
    if (major, minor) >= (1, 2):
        return EMERALD
    return SLATE


def theme_for_release(version: str, branding: Optional[dict] = None) -> Dict:
    branding = branding or {}
    want = str(branding.get("theme") or branding.get("id") or "").strip()
    base = _BY_ID.get(want) or theme_for_version(version)
    if not branding.get("name"):
        return base
    themed = dict(base)
    themed["name"] = str(branding["name"])
    themed["banner_title"] = str(branding["name"])
    themed["colors"] = dict(base["colors"])
    return themed
