# -*- coding: utf-8 -*-
"""Проверка SBOM (CycloneDX): хеш файла, формат и состав поставки."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any, Dict, List, Optional

from core.updater.models import Manifest, SbomComponent, SbomReport

# Если в SBOM есть библиотеки, эти имена обязательны.
KEY_LIBRARIES = ("cryptography",)
_UI_LIMIT = 200


class SbomError(Exception):
    """Несовпадение SBOM — статус sbom_mismatch."""

    def __init__(self, message: str, report: Optional[SbomReport] = None) -> None:
        super().__init__(message)
        self.report = report


class SbomChecker:
    CHUNK = 1024 * 1024

    @classmethod
    def sha256_file(cls, path: Path) -> str:
        h = hashlib.sha256()
        with path.open("rb") as f:
            while True:
                c = f.read(cls.CHUNK)
                if not c:
                    break
                h.update(c)
        return h.hexdigest()

    def check(
        self,
        manifest: Manifest,
        sbom_path: Optional[Path],
        package_path: Path,
        staging_dir: Optional[Path] = None,
    ) -> SbomReport:
        """
        Возвращает отчёт.
        Бросает SbomError при несоответствии (отчёт лежит в исключении).
        """
        report = SbomReport()
        notes: List[str] = report.notes

        if sbom_path is None or not Path(sbom_path).is_file():
            if manifest.sbom.sha256:
                raise SbomError(
                    "Файл SBOM не найден, но в манифесте указан sbom.sha256",
                    report,
                )
            notes.append("SBOM отсутствует — пропуск (в манифесте нет требования)")
            report.ok = True
            return report

        sbom_path = Path(sbom_path)
        actual_sbom_hash = self.sha256_file(sbom_path)
        exp = (manifest.sbom.sha256 or "").lower().strip()
        if exp and actual_sbom_hash != exp:
            raise SbomError(
                f"Хеш SBOM не совпал: ожидалось {exp}, получено {actual_sbom_hash}",
                report,
            )
        report.hash_ok = True
        notes.append(f"SHA-256 SBOM OK ({actual_sbom_hash[:16]}...)")

        try:
            data = json.loads(sbom_path.read_text(encoding="utf-8"))
        except Exception as e:
            raise SbomError(f"SBOM не JSON: {e}", report) from e
        if not isinstance(data, dict):
            raise SbomError("SBOM: ожидается JSON-объект", report)

        fmt = str(data.get("bomFormat") or "")
        report.bom_format = fmt or "CycloneDX"
        report.spec_version = str(data.get("specVersion") or "")
        if fmt.lower() != "cyclonedx":
            raise SbomError(
                f"Ожидался формат CycloneDX, получен: {fmt or 'пусто'}",
                report,
            )

        meta = data.get("metadata") if isinstance(data.get("metadata"), dict) else {}
        comp_meta = meta.get("component") if isinstance(meta.get("component"), dict) else {}
        report.app_name = str(comp_meta.get("name") or "")
        report.app_version = str(comp_meta.get("version") or "")
        if report.app_version and manifest.version and report.app_version != manifest.version:
            raise SbomError(
                f"Версия в SBOM ({report.app_version}) не совпадает "
                f"с манифестом ({manifest.version})",
                report,
            )
        if report.app_name or report.app_version:
            notes.append(
                f"Приложение в SBOM: {report.app_name or '—'} {report.app_version}".strip()
            )

        comps = self._extract_components(data)
        report.component_count = len(comps)
        if not comps:
            raise SbomError("SBOM не содержит состава компонентов", report)

        libraries = [c for c in comps if c.type == "library"]
        report.libraries = libraries
        report.components = comps[:_UI_LIMIT]
        notes.append(f"Компонентов в SBOM: {len(comps)}")

        if libraries:
            names = {c.name.lower() for c in libraries}
            missing = [n for n in KEY_LIBRARIES if n not in names]
            if missing:
                raise SbomError(
                    "В составе SBOM нет ключевых зависимостей: " + ", ".join(missing),
                    report,
                )
            shown = ", ".join(
                f"{c.name}@{c.version}" for c in libraries[:8]
            )
            notes.append(f"Ключевые зависимости присутствуют: {shown}")
        else:
            notes.append(
                "Библиотечных компонентов нет: состав поставки задан файлами и их SHA-256"
            )

        if staging_dir and staging_dir.is_dir():
            mismatches = self._match_files(staging_dir, comps)
            report.files_checked = self._files_compared
            if mismatches:
                raise SbomError(
                    "Несоответствие состава/хешей файлов SBOM: "
                    + "; ".join(mismatches[:5]),
                    report,
                )
            if report.files_checked:
                notes.append(
                    f"Состав файлов staging соответствует SBOM ({report.files_checked})"
                )
            else:
                notes.append("Файловых хешей в SBOM нет — сверен состав зависимостей")
        else:
            notes.append("Базовая проверка SBOM (хеш и состав) пройдена")

        report.ok = True
        return report

    def _extract_components(self, data: Dict[str, Any]) -> List[SbomComponent]:
        out: List[SbomComponent] = []
        components = data.get("components") or []
        if not isinstance(components, list):
            return out
        for c in components:
            if not isinstance(c, dict):
                continue
            name = str(c.get("name") or "")
            purl = str(c.get("purl") or "")
            ctype = str(c.get("type") or "")
            version = str(c.get("version") or "")
            sha = ""
            for h in c.get("hashes") or []:
                if not isinstance(h, dict):
                    continue
                alg = str(h.get("alg") or h.get("algorithm") or "").lower()
                if alg in ("sha-256", "sha256"):
                    sha = str(h.get("content") or "").lower()
                    break
            path = name
            for prop in c.get("properties") or []:
                if isinstance(prop, dict) and str(prop.get("name") or "").lower() in (
                    "path",
                    "file path",
                    "filepath",
                ):
                    path = str(prop.get("value") or path)
            out.append(
                SbomComponent(
                    name=path or name,
                    version=version,
                    type=ctype,
                    purl=purl,
                    sha256=sha,
                )
            )
        return out

    def _match_files(self, staging: Path, comps: List[SbomComponent]) -> List[str]:
        errors: List[str] = []
        self._files_compared = 0
        file_comps = [
            c
            for c in comps
            if c.sha256 and c.type in ("file", "")
        ]
        if not file_comps:
            file_comps = [
                c
                for c in comps
                if c.sha256 and ("/" in c.name or "\\" in c.name)
            ]
        for c in file_comps:
            rel = c.name
            if not rel:
                continue
            cand = staging / rel
            if not cand.is_file():
                name_only = Path(rel).name
                found = list(staging.rglob(name_only))
                if len(found) == 1:
                    cand = found[0]
                else:
                    errors.append(f"нет файла {rel}")
                    continue
            self._files_compared += 1
            actual = self.sha256_file(cand)
            if actual != c.sha256:
                errors.append(f"{rel}: sha mismatch")
        return errors
