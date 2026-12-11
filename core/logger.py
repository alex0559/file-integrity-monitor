# -*- coding: utf-8 -*-
"""Журналирование событий ИБ: файл (JSON/CSV/CEF) + SQLite."""

from __future__ import annotations

import csv
import json
import logging
import socket
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any, Dict, Optional

_log = logging.getLogger(__name__)

try:
    from core.models import now_str, get_host_ip
except Exception:

    def now_str() -> str:
        return datetime.now().strftime("%Y-%m-%d %H:%M:%S.%f")[:-3]

    def get_host_ip() -> str:
        try:
            return socket.gethostbyname(socket.gethostname())
        except Exception:
            return "127.0.0.1"


from core.paths import project_root

ROOT = project_root()


class SecurityLogger:
    def __init__(self, config, db, user_account: str = "system") -> None:
        self.config = config
        self.db = db
        self.user_account = user_account or "system"

        log_cfg: Dict[str, Any] = {}
        try:
            log_cfg = config.get("logging") or config.get("Logging") or {}
        except Exception:
            log_cfg = {}
        if not isinstance(log_cfg, dict):
            log_cfg = {}

        self.log_path = log_cfg.get("log_path") or "logs/security.log"
        self.log_format = str(log_cfg.get("log_format") or "JSON").upper()
        self.cleanup_period = self._parse_days(log_cfg.get("cleanup_period"), 30)
        self.max_file_size = self._parse_size(
            log_cfg.get("max_file_size"), 1_048_576
        )

        p = Path(str(self.log_path))
        if not p.is_absolute():
            p = ROOT / p
        p.parent.mkdir(parents=True, exist_ok=True)
        self._file = p

    # ------------------------------------------------------------------ parsers
    @staticmethod
    def _parse_days(value: Any, default: int = 30) -> int:
        """'30', '30d', '30 дней' -> 30."""
        if value is None or value == "":
            return default
        if isinstance(value, (int, float)):
            return int(value)
        s = str(value).strip().lower().replace(" ", "")
        for suf in ("days", "day", "дней", "день", "д", "d"):
            if s.endswith(suf):
                s = s[: -len(suf)]
                break
        try:
            return int(float(s))
        except Exception:
            return default

    @staticmethod
    def _parse_size(value: Any, default: int = 1_048_576) -> int:
        """'1048576', '1MB', '2m', '500kb' -> байты."""
        if value is None or value == "":
            return default
        if isinstance(value, (int, float)):
            return int(value)
        s = str(value).strip().lower().replace(" ", "")
        mult = 1
        if s.endswith("kb") or s.endswith("кб"):
            mult = 1024
            s = s[:-2]
        elif s.endswith("mb") or s.endswith("мб"):
            mult = 1024 * 1024
            s = s[:-2]
        elif s.endswith("gb") or s.endswith("гб"):
            mult = 1024 * 1024 * 1024
            s = s[:-2]
        elif s.endswith("k"):
            mult = 1024
            s = s[:-1]
        elif s.endswith("m"):
            mult = 1024 * 1024
            s = s[:-1]
        elif s.endswith("g"):
            mult = 1024 * 1024 * 1024
            s = s[:-1]
        try:
            return int(float(s) * mult)
        except Exception:
            return default

    # ------------------------------------------------------------------ net
    def _source_ip(self) -> str:
        return "127.0.0.1"

    def _host_ip(self) -> str:
        try:
            return get_host_ip()
        except Exception:
            return "127.0.0.1"

    # ------------------------------------------------------------------ write
    def log(
        self,
        description: str,
        *,
        category: str = "general",
        action: str = "info",
        level: str = "info",
        status: str = "success",
        file_path: str = "",
        user: Optional[str] = None,
        source_name: str = "IntegrityService",
        operation_start: Optional[str] = None,
        operation_end: Optional[str] = None,
    ) -> None:
        ts = now_str()
        user_account = user or self.user_account or "system"
        entry: Dict[str, Any] = {
            "event_datetime": ts,
            "source_name": source_name,
            "user_account": user_account,
            "source_ip": self._source_ip(),
            "host_ip": self._host_ip(),
            "operation_start": operation_start or ts,
            "operation_end": operation_end or ts,
            "description": description,
            "status": status,
            "action": action,
            "level": level,
            "file_path": file_path or "",
            "category": category,
        }

        # 1) SQLite
        try:
            if self.db is not None:
                self.db.add_event(
                    event_datetime=entry["event_datetime"],
                    source_name=entry["source_name"],
                    user_account=entry["user_account"],
                    source_ip=entry["source_ip"],
                    host_ip=entry["host_ip"],
                    operation_start=entry["operation_start"],
                    operation_end=entry["operation_end"],
                    description=entry["description"],
                    status=entry["status"],
                    action=entry["action"],
                    level=entry["level"],
                    file_path=entry["file_path"],
                    category=entry["category"],
                )
        except Exception as e:
            print("log db error:", e)

        # 2) file
        try:
            self._write_file(entry)
        except Exception as e:
            print("log file error:", e)

    def _write_file(self, entry: Dict[str, Any]) -> None:
        self._file.parent.mkdir(parents=True, exist_ok=True)

        # ротация по размеру
        try:
            if self._file.exists() and self._file.stat().st_size > self.max_file_size:
                bak = self._file.with_suffix(self._file.suffix + ".old")
                if bak.exists():
                    bak.unlink()
                self._file.rename(bak)
        except Exception as exc:
            _log.debug("пропущено исключение: %s", exc)

        fmt = self.log_format
        if fmt == "CSV":
            write_header = not self._file.exists()
            with self._file.open("a", encoding="utf-8", newline="") as f:
                w = csv.DictWriter(f, fieldnames=list(entry.keys()))
                if write_header:
                    w.writeheader()
                w.writerow(entry)
        elif fmt == "CEF":
            cef = (
                f"CEF:0|FIM|IntegrityApp|1.0|"
                f"{entry.get('action')}|{entry.get('description')}|"
                f"{entry.get('level')}| "
                f"src={entry.get('source_ip')} dst={entry.get('host_ip')} "
                f"suser={entry.get('user_account')} "
                f"filePath={entry.get('file_path')} cat={entry.get('category')}"
            )
            with self._file.open("a", encoding="utf-8") as f:
                f.write(cef + "\n")
        else:
            # JSON (по умолчанию) — одна строка на событие
            with self._file.open("a", encoding="utf-8") as f:
                f.write(json.dumps(entry, ensure_ascii=False) + "\n")

    # ------------------------------------------------------------------ domain
    def log_auth(self, success: bool, description: str, user: str = "") -> None:
        self.log(
            description,
            category="auth",
            action="login_success" if success else "login_fail",
            level="info" if success else "warning",
            status="success" if success else "failure",
            user=user or self.user_account,
            source_name="AuthService",
        )

    def log_logout(self, user: str = "") -> None:
        self.log(
            f"Выход пользователя: {user or self.user_account}",
            category="auth",
            action="logout",
            level="info",
            status="success",
            user=user or self.user_account,
            source_name="AuthService",
        )

    def log_user_manage(
        self, action: str, username: str, details: str = ""
    ) -> None:
        self.log(
            f"Учётная запись '{username}': {action}. {details}".strip(),
            category="account",
            action=action,
            level="info",
            status="success",
            source_name="UserManager",
        )

    def log_config_change(self, path: str, old: Any, new: Any) -> None:
        self.log(
            f"Изменение конфигурации {path}: {old!r} → {new!r}",
            category="config",
            action="modify",
            level="warning",
            status="success",
            source_name="ConfigManager",
        )

    def log_baseline_add(self, path: str, count: int = 1) -> None:
        extra = f" ({count} файлов)" if count > 1 else ""
        self.log(
            f"Добавлено в эталон: {path}{extra}",
            category="object",
            action="baseline_add",
            level="info",
            status="success",
            file_path=str(path),
            source_name="IntegrityService",
        )

    def log_baseline_remove(self, path: str) -> None:
        self.log(
            f"Удалено из эталона: {path}",
            category="object",
            action="baseline_remove",
            level="warning",
            status="success",
            file_path=str(path),
            source_name="IntegrityService",
        )

    def log_check(
        self,
        summary: Dict[str, Any],
        op_start: str = "",
        op_end: str = "",
    ) -> None:
        bad = bool(
            summary.get("modified")
            or summary.get("missing")
            or summary.get("error")
        )
        self.log(
            f"Проверка целостности: {summary}",
            category="object",
            action="check",
            level="critical" if bad else "info",
            status="failure" if bad else "success",
            source_name="IntegrityService",
            operation_start=op_start or None,
            operation_end=op_end or None,
        )

    def log_file_event(
        self, path: str, status: str, details: str = ""
    ) -> None:
        bad = status in ("modified", "missing", "error")
        self.log(
            f"Файл {path}: {status}. {details}".strip(),
            category="object",
            action=status,
            level="critical" if bad else "info",
            status="failure" if bad else "success",
            file_path=str(path),
            source_name="IntegrityService",
        )

    def log_self_check(self, ok: bool, description: str) -> None:
        self.log(
            description,
            category="self_check",
            action="self_check_ok" if ok else "self_check_fail",
            level="info" if ok else "critical",
            status="success" if ok else "failure",
            source_name="SelfIntegrity",
        )

    def log_info(self, source: str, description: str) -> None:
        self.log(
            description,
            category="general",
            action="info",
            level="info",
            status="success",
            source_name=source or "App",
        )

    def cleanup_old_logs(self) -> int:
        """Удаляет события старше cleanup_period дней. Возвращает число удалённых."""
        removed = 0
        try:
            cutoff = (
                datetime.now() - timedelta(days=self.cleanup_period)
            ).strftime("%Y-%m-%d %H:%M:%S")
            cur = self.db.conn.execute(
                "DELETE FROM security_events WHERE event_datetime < ?",
                (cutoff,),
            )
            self.db.conn.commit()
            removed = cur.rowcount or 0
        except Exception as e:
            print("cleanup error:", e)
        return removed