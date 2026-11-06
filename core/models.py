"""core/models.py — модели данных (п. 2.2 задания)."""

from __future__ import annotations

from dataclasses import asdict, dataclass
from datetime import datetime
from typing import Any, Dict, Optional
import json
import socket


def now_str() -> str:
    """YYYY-MM-DD HH:MM:SS.mmm"""
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S.%f")[:-3]


def get_host_ip() -> str:
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        ip = s.getsockname()[0]
        s.close()
        return ip
    except Exception:
        return "127.0.0.1"


@dataclass
class LogEntry:
    """Обязательные поля записи лога + поля для цветовой маркировки."""

    event_datetime: str
    source_name: str
    user_account: str
    source_ip: str
    host_ip: str
    operation_start: str
    operation_end: str
    description: str
    status: Optional[str] = None       # success | failure
    action: Optional[str] = None       # modify | delete | check | add | login | logout
    level: Optional[str] = None        # info | warning | critical
    file_path: Optional[str] = None
    category: Optional[str] = None     # auth | account_config | object_action

    def to_dict(self) -> Dict[str, Any]:
        return {k: v for k, v in asdict(self).items() if v is not None}

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), ensure_ascii=False)

    def to_csv_row(self) -> str:
        vals = [
            self.event_datetime,
            self.source_name,
            self.user_account,
            self.source_ip,
            self.host_ip,
            self.operation_start,
            self.operation_end,
            self.description,
            self.status or "",
            self.action or "",
            self.level or "",
            self.file_path or "",
            self.category or "",
        ]
        return ",".join(
            f'"{str(v).replace(chr(34), chr(34) + chr(34))}"' for v in vals
        )

    @staticmethod
    def csv_header() -> str:
        return ",".join([
            "event_datetime", "source_name", "user_account", "source_ip",
            "host_ip", "operation_start", "operation_end", "description",
            "status", "action", "level", "file_path", "category",
        ])

    @classmethod
    def create(
        cls,
        source_name: str,
        description: str,
        user_account: str = "local_user",
        source_ip: str = "127.0.0.1",
        operation_start: Optional[str] = None,
        operation_end: Optional[str] = None,
        status: Optional[str] = None,
        action: Optional[str] = None,
        level: str = "info",
        file_path: Optional[str] = None,
        category: Optional[str] = None,
    ) -> "LogEntry":
        ts = now_str()
        return cls(
            event_datetime=ts,
            source_name=source_name,
            user_account=user_account,
            source_ip=source_ip,
            host_ip=get_host_ip(),
            operation_start=operation_start or ts,
            operation_end=operation_end or ts,
            description=description,
            status=status,
            action=action,
            level=level,
            file_path=file_path,
            category=category,
        )