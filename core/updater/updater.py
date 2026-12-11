# -*- coding: utf-8 -*-
"""
Updater — оркестратор офлайн-обновления (Вариант Б).
Поток: manifest → signature → sha256 → extract staging → SBOM → swap → audit.
"""

from __future__ import annotations

import json
import logging
import re
import shutil
from pathlib import Path
from typing import Any, Callable, Optional, Union

_log = logging.getLogger(__name__)

from core.updater.audit import LocalAuditLogger
from core.updater.file_source import FileSource
from core.updater.hash_verifier import HashVerifier, HashVerifierError
from core.updater.installer import Installer, InstallerError
from core.updater.models import UpdateResult
from core.updater.rollback import Rollbacker, RollbackError
from core.updater.sbom import SbomChecker, SbomError
from core.updater.signature import SignatureError, SignatureVerifier


class UpdateError(Exception):
    def __init__(self, message: str, status: str = "failed") -> None:
        super().__init__(message)
        self.status = status


def _parse_version(v: str) -> tuple:
    nums = re.findall(r"\d+", v or "0")
    parts = [int(x) for x in nums[:4]]
    while len(parts) < 3:
        parts.append(0)
    return tuple(parts)


def version_less(a: str, b: str) -> bool:
    """True если a < b."""
    return _parse_version(a) < _parse_version(b)


def version_greater(a: str, b: str) -> bool:
    return _parse_version(a) > _parse_version(b)


class Updater:
    def __init__(
        self,
        *,
        app_dir: Union[str, Path],
        staging_dir: Union[str, Path],
        backup_dir: Union[str, Path],
        public_key_path: Union[str, Path],
        current_version: str = "1.0.0",
        db: Any = None,
        username: str = "",
        device_id: str = "",
        ip: str = "",
    ) -> None:
        self.app_dir = Path(app_dir)
        self.staging_dir = Path(staging_dir)
        self.backup_dir = Path(backup_dir)
        self.public_key_path = Path(public_key_path)
        self.current_version = str(current_version or "1.0.0")
        self.username = username
        self.device_id = device_id
        self.ip = ip
        self.audit = LocalAuditLogger(db)
        self.installer = Installer(self.app_dir, self.staging_dir, self.backup_dir)
        self.rollbacker = Rollbacker(self.app_dir, self.backup_dir, self.staging_dir)

    def _audit(self, status: str, message: str, to_version: str = "") -> None:
        self.audit.log(
            username=self.username,
            device_id=self.device_id,
            from_version=self.current_version,
            to_version=to_version,
            status=status,
            ip=self.ip,
            message=message,
        )

    def apply(
        self,
        manifest_path: Union[str, Path],
        *,
        perform_install: bool = True,
        progress: Optional[Callable[[str], None]] = None,
    ) -> UpdateResult:
        def log(msg: str) -> None:
            result.add(msg)
            if progress:
                try:
                    progress(msg)
                except Exception as exc:
                    _log.debug("пропущено исключение: %s", exc)

        result = UpdateResult(
            ok=False,
            status="failed",
            from_version=self.current_version,
        )
        to_ver = ""
        swapped = False

        try:
            log(f"Текущая версия: {self.current_version}")
            log(f"Манифест: {manifest_path}")

            source = FileSource(Path(manifest_path))
            manifest, _raw, data = source.load_manifest()
            to_ver = manifest.version
            result.to_version = to_ver
            result.release_date = manifest.release_date
            log(f"Целевая версия: {to_ver}")

            # min_supported
            if version_greater(manifest.min_supported, self.current_version):
                msg = (
                    f"Текущая версия {self.current_version} ниже минимально "
                    f"поддерживаемой {manifest.min_supported}. Нужна чистая установка."
                )
                log(msg)
                self._audit("failed", msg, to_ver)
                result.status = "failed"
                result.message = msg
                return result

            # 1. Подпись
            log("Проверка подписи манифеста...")
            verifier = SignatureVerifier(self.public_key_path)
            verifier.verify_manifest_dict(data)
            log("Подпись манифеста OK")

            # 2. Пакет + hash
            package = source.resolve_package(manifest)
            log(f"Пакет: {package}")
            self._audit("downloaded", f"Пакет обнаружен: {package.name}", to_ver)

            HashVerifier.verify_package(
                package, manifest.package_sha256, manifest.package_size
            )
            log("SHA-256 пакета OK")
            self._audit("verified", "Подпись и хеш пакета проверены", to_ver)

            # SBOM: хеш, формат CycloneDX и состав (до распаковки)
            log("Проверка SBOM...")
            sbom_path = source.resolve_sbom(manifest)
            try:
                report = SbomChecker().check(manifest, sbom_path, package, None)
                result.sbom_report = report
                for n in report.notes:
                    log(n)
            except SbomError as e:
                result.sbom_report = getattr(e, "report", None)
                self._audit("sbom_mismatch", str(e), to_ver)
                result.status = "sbom_mismatch"
                result.message = str(e)
                log(str(e))
                return result

            if not perform_install:
                result.ok = True
                result.status = "verified"
                result.message = "Проверки пройдены (установка не выполнялась)"
                if result.sbom_report is not None:
                    log(result.sbom_report.summary())
                log(result.message)
                return result

            # 3. Распаковка
            log("Распаковка в staging...")
            self.installer.extract_package(package)
            log(f"Staging: {self.staging_dir}")

            # 4. Сверка файлового состава SBOM со staging
            log("Сверка файлов SBOM со staging...")
            try:
                report = SbomChecker().check(
                    manifest, sbom_path, package, self.staging_dir
                )
                result.sbom_report = report
                for n in report.notes:
                    log(n)
                log(report.summary())
            except SbomError as e:
                result.sbom_report = getattr(e, "report", None)
                self._audit("sbom_mismatch", str(e), to_ver)
                if self.staging_dir.exists():
                    shutil.rmtree(self.staging_dir, ignore_errors=True)
                result.status = "sbom_mismatch"
                result.message = str(e)
                log(str(e))
                return result

            branding_file = self.staging_dir / "branding.json"
            if branding_file.is_file():
                try:
                    loaded = json.loads(branding_file.read_text(encoding="utf-8"))
                    if isinstance(loaded, dict):
                        result.branding = loaded
                        log(
                            "Оформление пакета: "
                            + str(loaded.get("name") or loaded.get("theme") or "branding.json")
                        )
                except Exception as e:
                    log(f"branding.json не прочитан: {e}")

            # 5. Атомарная установка
            log("Атомарная установка (app ↔ backup)...")
            try:
                self.installer.atomic_swap(log=log)
                swapped = True
            except Exception as e:
                log(f"Ошибка установки: {e}")
                try:
                    self.rollbacker.rollback(log=log)
                    self._audit("rolled_back", f"Откат после ошибки: {e}", to_ver)
                    result.status = "rolled_back"
                    result.message = f"Установка отменена, выполнен откат: {e}"
                except Exception as re:
                    self._audit("failed", f"Сбой и откат не удался: {e}; {re}", to_ver)
                    result.status = "failed"
                    result.message = f"Сбой установки и отката: {e}; {re}"
                return result

            msg = f"Установлено {self.current_version} → {to_ver}"
            self._audit("installed", msg, to_ver)
            result.ok = True
            result.status = "installed"
            result.message = msg
            log(msg)
            return result

        except SignatureError as e:
            self._audit("failed", f"signature: {e}", to_ver)
            result.status = "failed"
            result.message = str(e)
            log(str(e))
            return result
        except HashVerifierError as e:
            self._audit("failed", f"hash: {e}", to_ver)
            result.status = "failed"
            result.message = str(e)
            log(str(e))
            return result
        except UpdateError as e:
            self._audit(e.status, str(e), to_ver)
            result.status = e.status
            result.message = str(e)
            log(str(e))
            return result
        except Exception as e:
            if swapped:
                try:
                    self.rollbacker.rollback(log=log)
                    self._audit("rolled_back", str(e), to_ver)
                    result.status = "rolled_back"
                    result.message = f"Откат: {e}"
                    return result
                except RollbackError as re:
                    self._audit("failed", f"{e}; rollback: {re}", to_ver)
            else:
                self._audit("failed", str(e), to_ver)
            result.status = "failed"
            result.message = str(e)
            log(str(e))
            return result