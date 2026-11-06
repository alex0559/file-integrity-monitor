# -*- coding: utf-8 -*-
"""Чтение и цветовая разметка журнала ИБ."""

from __future__ import annotations

from typing import Any, Dict, List, Optional


# Цвета по заданию
COLOR_AUTH_OK = "#1A7F37"       # успешная аутентификация — зелёный
COLOR_AUTH_FAIL = "#CF222E"     # неуспешная — красный
COLOR_MODIFY = "#C9A000"        # изменение — жёлтый
COLOR_DELETE = "#D47600"        # удаление — оранжевый
COLOR_CRITICAL = "#8B0000"      # critical — тёмно-красный
COLOR_INFO = "#0550AE"          # info — синий
COLOR_DEFAULT = "#333333"


class LogAnalyzer:
    def __init__(self, db) -> None:
        self.db = db

    def analyze(
        self,
        text: Optional[str] = None,
        level: Optional[str] = None,
        limit: int = 500,
    ) -> List[Dict[str, Any]]:
        rows: List[Dict[str, Any]] = []
        try:
            rows = self.db.list_events(limit=limit)
        except Exception as e:
            print("LogAnalyzer list_events error:", e)
            # прямой SQL fallback
            try:
                cur = self.db.conn.execute(
                    "SELECT * FROM security_events ORDER BY id DESC LIMIT ?",
                    (limit,),
                )
                rows = [dict(r) for r in cur.fetchall()]
            except Exception as e2:
                print("LogAnalyzer SQL error:", e2)
                return []

        out: List[Dict[str, Any]] = []
        text_l = (text or "").strip().lower()
        level_l = (level or "").strip().lower()

        for r in rows:
            e = dict(r)
            desc = str(e.get("description") or "")
            lvl = str(e.get("level") or "").lower()
            action = str(e.get("action") or "").lower()
            cat = str(e.get("category") or "").lower()
            status = str(e.get("status") or "").lower()

            if level_l and lvl != level_l:
                continue
            if text_l:
                blob = " ".join(
                    [
                        desc,
                        str(e.get("user_account") or ""),
                        action,
                        cat,
                        str(e.get("file_path") or ""),
                    ]
                ).lower()
                if text_l not in blob:
                    continue

            e["_event_type"] = self._event_type(cat, action, status, desc)
            e["_color"] = self._color(cat, action, lvl, status, desc)
            out.append(e)
        return out

    def _event_type(
        self, cat: str, action: str, status: str, desc: str
    ) -> str:
        d = desc.lower()
        if cat == "auth" or "вход" in d or "login" in action or "auth" in action:
            if status == "failure" or "fail" in action or "неуспеш" in d:
                return "Аутентификация (ошибка)"
            if "logout" in action or "выход" in d:
                return "Выход"
            return "Аутентификация"
        if cat in ("account", "user") or "учётн" in d or "user" in action:
            return "Управление УЗ"
        if cat == "config" or "конфиг" in d:
            return "Конфигурация"
        if cat == "self_check" or "самопров" in d or "целостность по" in d:
            return "Самопроверка ПО"
        if cat == "object" or action in (
            "check",
            "baseline_add",
            "baseline_remove",
            "modified",
            "missing",
        ):
            return "Объект контроля"
        return cat or "Событие"

    def _color(
        self,
        cat: str,
        action: str,
        level: str,
        status: str,
        desc: str,
    ) -> str:
        d = desc.lower()
        a = action.lower()

        # critical
        if level == "critical" or a in ("modified", "missing", "error"):
            if a in ("baseline_remove", "delete") or "удал" in d:
                return COLOR_DELETE
            if a in ("modified", "modify") or "измен" in d:
                return COLOR_MODIFY
            return COLOR_CRITICAL

        # auth
        if cat == "auth" or "login" in a or "вход" in d or "auth" in a:
            if status == "failure" or "fail" in a or "неуспеш" in d or "неверн" in d:
                return COLOR_AUTH_FAIL
            return COLOR_AUTH_OK

        # delete / remove
        if a in ("delete", "baseline_remove", "logout") or "удал" in d:
            return COLOR_DELETE

        # modify
        if a in ("modify", "modified", "baseline_add") or "измен" in d:
            return COLOR_MODIFY

        # warning
        if level == "warning":
            return COLOR_MODIFY

        # info default
        if level == "info" or status == "success":
            return COLOR_INFO

        return COLOR_DEFAULT