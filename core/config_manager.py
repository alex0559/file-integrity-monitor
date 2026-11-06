"""core/config_manager.py — работа с конфигурационным файлом (п. 3)."""

from __future__ import annotations

import json
import re
from copy import deepcopy
from pathlib import Path
from typing import Any, Callable, Dict, Optional


class ConfigManager:
    DEFAULTS: Dict[str, Any] = {
        "logging": {
            "log_path": "logs/security.log",
            "log_format": "JSON",
            "cleanup_period": "30d",
            "max_file_size": "100MB",
        },
        "crypto": {
            "encryption": "AES-256-GCM",
            "hashing": "SHA-256",
            "digital_signature": "ECDSA-P256",
        },
        "integrity": {
            "default_algorithm": "sha256",
            "baseline_path": "baseline.json",
            "chunk_size": 8192,
        },
        "database": {
            "path": "data/integrity.db",
        },
        "app": {
            "name": "File Integrity Monitor",
            "version": "1.0.0",
            "build_date": "2025-03-22 14:32:00",
        },
        "self_check": {
            "files": [
                "main.py",
                "integrity_core.py",
                "gui_app.py",
            ],
            "hashes_file": "keys/baseline_hashes.json",
            "public_key_path": "keys/public.pem",
            "signatures_dir": "keys/signatures",
        },
    }

    def __init__(self, config_path: str = "config/app_config.json"):
        self.config_path = Path(config_path)
        self._data: Dict[str, Any] = {}
        self._on_change: Optional[Callable[[str, Any, Any], None]] = None
        self.load()

    def set_change_callback(
        self, cb: Callable[[str, Any, Any], None]
    ) -> None:
        self._on_change = cb

    def load(self) -> None:
        if not self.config_path.exists():
            self._data = deepcopy(self.DEFAULTS)
            self.config_path.parent.mkdir(parents=True, exist_ok=True)
            self.save()
            return
        with open(self.config_path, "r", encoding="utf-8") as f:
            loaded = json.load(f)
        self._data = deepcopy(self.DEFAULTS)
        self._deep_update(self._data, loaded)

    def save(self) -> None:
        self.config_path.parent.mkdir(parents=True, exist_ok=True)
        with open(self.config_path, "w", encoding="utf-8") as f:
            json.dump(self._data, f, indent=2, ensure_ascii=False)

    @staticmethod
    def _deep_update(base: dict, override: dict) -> None:
        for k, v in override.items():
            if isinstance(v, dict) and isinstance(base.get(k), dict):
                ConfigManager._deep_update(base[k], v)
            else:
                base[k] = v

    def get(self, *keys: str, default: Any = None) -> Any:
        node = self._data
        for k in keys:
            if not isinstance(node, dict) or k not in node:
                return default
            node = node[k]
        return node

    def set(self, *keys_and_value: Any) -> None:
        *keys, value = keys_and_value
        if not keys:
            raise ValueError("Укажите путь к параметру")
        node = self._data
        for k in keys[:-1]:
            node = node.setdefault(k, {})
        old = node.get(keys[-1])
        node[keys[-1]] = value
        self.save()
        if self._on_change and old != value:
            self._on_change(".".join(str(k) for k in keys), old, value)

    @property
    def raw(self) -> Dict[str, Any]:
        return self._data

    @staticmethod
    def parse_size(size_str: str) -> int:
        m = re.match(r"^\s*(\d+)\s*(B|KB|MB|GB)?\s*$", str(size_str), re.I)
        if not m:
            return 100 * 1024 * 1024
        n = int(m.group(1))
        unit = (m.group(2) or "B").upper()
        mult = {"B": 1, "KB": 1024, "MB": 1024 ** 2, "GB": 1024 ** 3}
        return n * mult[unit]

    @staticmethod
    def parse_period_days(period: str) -> int:
        m = re.match(r"^\s*(\d+)\s*d\s*$", str(period), re.I)
        return int(m.group(1)) if m else 30