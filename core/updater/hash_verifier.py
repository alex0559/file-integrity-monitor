# -*- coding: utf-8 -*-
"""Проверка SHA-256 пакета обновления."""

from __future__ import annotations

import hashlib
from pathlib import Path
from typing import Union


class HashVerifierError(Exception):
    pass


class HashVerifier:
    CHUNK = 1024 * 1024

    @classmethod
    def sha256_file(cls, path: Union[str, Path]) -> str:
        p = Path(path)
        h = hashlib.sha256()
        with p.open("rb") as f:
            while True:
                chunk = f.read(cls.CHUNK)
                if not chunk:
                    break
                h.update(chunk)
        return h.hexdigest()

    @classmethod
    def verify_package(
        cls,
        package_path: Union[str, Path],
        expected_sha256: str,
        expected_size: int = 0,
    ) -> str:
        p = Path(package_path)
        if not p.is_file():
            raise HashVerifierError(f"Пакет не найден: {p}")
        if expected_size and p.stat().st_size != int(expected_size):
            raise HashVerifierError(
                f"Размер пакета {p.stat().st_size} != ожидаемому {expected_size}"
            )
        actual = cls.sha256_file(p)
        exp = (expected_sha256 or "").lower().strip()
        if not exp:
            raise HashVerifierError("В манифесте нет package_sha256")
        if actual != exp:
            raise HashVerifierError(
                f"SHA-256 пакета не совпал: ожидалось {exp}, получено {actual}"
            )
        return actual