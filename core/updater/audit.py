# -*- coding: utf-8 -*-
"""Локальный аудит обновлений → SQLite update_audit."""

from __future__ import annotations

import logging
from typing import Any, List, Optional

_log = logging.getLogger(__name__)


class LocalAuditLogger:
    def __init__(self, db: Any) -> None:
        self.db = db

    def log(
        self,
        *,
        username: str = "",
        device_id: str = "",
        from_version: str = "",
        to_version: str = "",
        status: str = "",
        ip: str = "",
        message: str = "",
    ) -> None:
        if self.db is None:
            return
        try:
            self.db.add_update_audit(
                username=username,
                device_id=device_id,
                from_version=from_version,
                to_version=to_version,
                status=status,
                ip=ip,
                message=message,
            )
        except Exception:
            # аудит не должен ронять установку молча — пробуем событие ИБ
            try:
                if hasattr(self.db, "add_event"):
                    self.db.add_event(
                        user_account=username,
                        description=f"update_audit: {status} {message}",
                        status=status,
                        action="update",
                        level="warning",
                        category="update",
                    )
            except Exception as exc:
                _log.debug("пропущено исключение: %s", exc)

    def list(self, limit: int = 200) -> List[dict]:
        if self.db is None:
            return []
        try:
            return self.db.list_update_audit(limit=limit)
        except Exception:
            return []