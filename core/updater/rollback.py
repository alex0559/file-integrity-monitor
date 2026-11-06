# -*- coding: utf-8 -*-
"""Откат из backup/ при сбое установки."""

from __future__ import annotations

import os
import shutil
from pathlib import Path
from typing import Callable, Optional, Union


class RollbackError(Exception):
    pass


class Rollbacker:
    def __init__(
        self,
        app_dir: Union[str, Path],
        backup_dir: Union[str, Path],
        staging_dir: Optional[Union[str, Path]] = None,
    ) -> None:
        self.app_dir = Path(app_dir).resolve()
        self.backup_dir = Path(backup_dir).resolve()
        self.staging_dir = Path(staging_dir).resolve() if staging_dir else None

    def rollback(self, log: Optional[Callable[[str], None]] = None) -> None:
        def _log(msg: str) -> None:
            if log:
                log(msg)

        if not self.backup_dir.exists():
            raise RollbackError(f"Нет backup для отката: {self.backup_dir}")

        # Убираем повреждённый app/staging
        if self.app_dir.exists():
            broken = self.app_dir.parent / (self.app_dir.name + ".broken")
            if broken.exists():
                shutil.rmtree(broken, ignore_errors=True)
            _log(f"Сбойный app → {broken.name}")
            try:
                os.replace(str(self.app_dir), str(broken))
            except Exception:
                shutil.rmtree(self.app_dir, ignore_errors=True)

        _log("Восстановление app из backup")
        os.replace(str(self.backup_dir), str(self.app_dir))

        if self.staging_dir and self.staging_dir.exists():
            shutil.rmtree(self.staging_dir, ignore_errors=True)
        _log("Откат завершён")