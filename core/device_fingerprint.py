# -*- coding: utf-8 -*-
"""Отпечаток устройства (device_id) по заданию."""

from __future__ import annotations

import hashlib
import logging
import platform
import uuid
from pathlib import Path

_log = logging.getLogger(__name__)


def _mac_address() -> str:
    node = uuid.getnode()
    return ":".join(f"{(node >> i) & 0xFF:02x}" for i in range(40, -1, -8))


def _machine_id() -> str:
    """Windows MachineGuid / Linux /etc/machine-id / fallback."""
    # Windows registry
    try:
        import winreg

        key = winreg.OpenKey(
            winreg.HKEY_LOCAL_MACHINE,
            r"SOFTWARE\Microsoft\Cryptography",
        )
        val, _ = winreg.QueryValueEx(key, "MachineGuid")
        winreg.CloseKey(key)
        if val:
            return str(val)
    except Exception as exc:
        _log.debug("пропущено исключение: %s", exc)

    for p in ("/etc/machine-id", "/var/lib/dbus/machine-id"):
        try:
            t = Path(p).read_text(encoding="utf-8").strip()
            if t:
                return t
        except Exception as exc:
            _log.debug("пропущено исключение: %s", exc)

    return str(uuid.getnode())


def collect_raw_parts() -> dict:
    return {
        "hostname": platform.node() or "unknown",
        "platform": f"{platform.system()}|{platform.release()}",
        "mac": _mac_address(),
        "machine_id": _machine_id(),
    }


def get_device_id() -> str:
    """
    hostname|platform|mac|machine_id → SHA-256 hex.
    """
    parts = collect_raw_parts()
    raw = "|".join(
        [
            parts["hostname"],
            parts["platform"],
            parts["mac"],
            parts["machine_id"],
        ]
    )
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def device_id_short() -> str:
    return get_device_id()[:16]