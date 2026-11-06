# -*- coding: utf-8 -*-
"""Распаковка в staging и атомарная замена каталогов app ↔ backup."""

from __future__ import annotations

import os
import shutil
import tempfile
import zipfile
from pathlib import Path
from typing import Callable, List, Optional, Union


class InstallerError(Exception):
    pass


class Installer:
    def __init__(
        self,
        app_dir: Union[str, Path],
        staging_dir: Union[str, Path],
        backup_dir: Union[str, Path],
    ) -> None:
        self.app_dir = Path(app_dir).resolve()
        self.staging_dir = Path(staging_dir).resolve()
        self.backup_dir = Path(backup_dir).resolve()

    def clear_dir(self, path: Path) -> None:
        if path.exists():
            shutil.rmtree(path, ignore_errors=True)
        path.mkdir(parents=True, exist_ok=True)

    def extract_package(self, package_zip: Path) -> Path:
        if not zipfile.is_zipfile(package_zip):
            raise InstallerError(f"Не ZIP-архив: {package_zip}")
        self.clear_dir(self.staging_dir)
        with zipfile.ZipFile(package_zip, "r") as zf:
            self._safe_extract(zf, self.staging_dir)
        # Если внутри один корневой каталог — можно поднять содержимое
        children = [p for p in self.staging_dir.iterdir()]
        if len(children) == 1 and children[0].is_dir():
            top = children[0]
            # переносим наверх
            tmp = Path(tempfile.mkdtemp(prefix="upd_flatten_"))
            try:
                for item in top.iterdir():
                    shutil.move(str(item), str(tmp / item.name))
                shutil.rmtree(self.staging_dir, ignore_errors=True)
                shutil.move(str(tmp), str(self.staging_dir))
            except Exception:
                shutil.rmtree(tmp, ignore_errors=True)
                raise
        return self.staging_dir

    def _safe_extract(self, zf: zipfile.ZipFile, dest: Path) -> None:
        dest = dest.resolve()
        for member in zf.infolist():
            name = member.filename
            if not name or name.endswith("/"):
                continue
            # path traversal guard
            target = (dest / name).resolve()
            if not str(target).startswith(str(dest) + os.sep) and target != dest:
                raise InstallerError(f"Небезопасный путь в архиве: {name}")
            target.parent.mkdir(parents=True, exist_ok=True)
            with zf.open(member, "r") as src, open(target, "wb") as out:
                shutil.copyfileobj(src, out)

    def atomic_swap(self, log: Optional[Callable[[str], None]] = None) -> None:
        """
        app -> backup; staging -> app.
        При ошибке — исключение (откат делает Rollbacker).
        """
        def _log(msg: str) -> None:
            if log:
                log(msg)

        if not self.staging_dir.exists() or not any(self.staging_dir.iterdir()):
            raise InstallerError("staging пуст — нечего устанавливать")

        # Удаляем старый backup
        if self.backup_dir.exists():
            _log(f"Удаление старого backup: {self.backup_dir}")
            shutil.rmtree(self.backup_dir, ignore_errors=False)

        if not self.app_dir.exists():
            self.app_dir.mkdir(parents=True, exist_ok=True)

        _log(f"Переименование app → backup")
        os.replace(str(self.app_dir), str(self.backup_dir))

        try:
            _log(f"Переименование staging → app")
            os.replace(str(self.staging_dir), str(self.app_dir))
        except Exception:
            # частичный откат app
            if self.backup_dir.exists() and not self.app_dir.exists():
                os.replace(str(self.backup_dir), str(self.app_dir))
            raise

        _log("Атомарная замена выполнена")