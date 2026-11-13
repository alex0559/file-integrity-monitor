# -*- coding: utf-8 -*-
"""Модели манифеста и результата обновления."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional


def _as_int(value: Any, field_name: str, default: int = 0) -> int:
    """Целое из поля внешнего JSON. Нечисловой тип — ValueError, не TypeError."""
    if value is None or value == "":
        return default
    if isinstance(value, bool):
        return int(value)
    if isinstance(value, int):
        return value
    if isinstance(value, float):
        if value != value or value in (float("inf"), float("-inf")):
            raise ValueError(f"{field_name} не является конечным числом")
        return int(value)
    if isinstance(value, str):
        text = value.strip()
        if not text:
            return default
        try:
            return int(text, 10)
        except ValueError as exc:
            raise ValueError(f"{field_name} должен быть целым числом") from exc
    raise ValueError(f"{field_name} должен быть целым числом")


@dataclass
class SbomInfo:
    format: str = "CycloneDX"
    path: str = ""
    url: str = ""
    sha256: str = ""

    @classmethod
    def from_dict(cls, data: Optional[Dict[str, Any]]) -> "SbomInfo":
        data = data or {}
        return cls(
            format=str(data.get("format") or "CycloneDX"),
            path=str(data.get("path") or data.get("url") or ""),
            url=str(data.get("url") or ""),
            sha256=str(data.get("sha256") or "").lower(),
        )


@dataclass
class Manifest:
    version: str
    min_supported: str = "0.0.0"
    release_date: str = ""
    os: str = "win"
    arch: str = "x64"
    package_path: str = ""
    package_url: str = ""
    package_size: int = 0
    package_sha256: str = ""
    signature: str = ""
    sbom: SbomInfo = field(default_factory=SbomInfo)
    critical: bool = False
    raw: Dict[str, Any] = field(default_factory=dict)

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "Manifest":
        pkg = (
            data.get("package_path")
            or data.get("package")
            or data.get("package_url")
            or ""
        )
        return cls(
            version=str(data.get("version") or "").strip(),
            min_supported=str(data.get("min_supported") or "0.0.0").strip(),
            release_date=str(data.get("release_date") or ""),
            os=str(data.get("os") or "win"),
            arch=str(data.get("arch") or "x64"),
            package_path=str(pkg),
            package_url=str(data.get("package_url") or ""),
            package_size=_as_int(data.get("package_size"), "package_size"),
            package_sha256=str(data.get("package_sha256") or "").lower().strip(),
            signature=str(data.get("signature") or "").strip(),
            sbom=SbomInfo.from_dict(data.get("sbom") if isinstance(data.get("sbom"), dict) else {}),
            critical=bool(data.get("critical") or False),
            raw=dict(data),
        )


@dataclass
class SbomComponent:
    name: str = ""
    version: str = ""
    type: str = ""
    purl: str = ""
    sha256: str = ""

    def to_dict(self) -> Dict[str, str]:
        return {
            "name": self.name,
            "version": self.version,
            "type": self.type,
            "purl": self.purl,
            "sha256": self.sha256,
        }


@dataclass
class SbomReport:
    """Итог проверки SBOM, который показывает GUI."""

    ok: bool = False
    notes: List[str] = field(default_factory=list)
    bom_format: str = ""
    spec_version: str = ""
    app_name: str = ""
    app_version: str = ""
    component_count: int = 0
    files_checked: int = 0
    hash_ok: bool = False
    libraries: List[SbomComponent] = field(default_factory=list)
    components: List[SbomComponent] = field(default_factory=list)

    def summary(self) -> str:
        if self.libraries:
            libs = ", ".join(
                f"{c.name} {c.version}".strip() for c in self.libraries[:6]
            )
        else:
            libs = "файловый состав поставки"
        hash_txt = "хеш SBOM совпал" if self.hash_ok else "хеш SBOM не проверен"
        return (
            f"SBOM {self.bom_format or 'CycloneDX'} {self.spec_version}: "
            f"{self.component_count} комп., сверено файлов {self.files_checked}, "
            f"{hash_txt}. Состав: {libs}"
        )

    def to_dict(self) -> Dict[str, Any]:
        return {
            "ok": self.ok,
            "notes": list(self.notes),
            "bom_format": self.bom_format,
            "spec_version": self.spec_version,
            "app_name": self.app_name,
            "app_version": self.app_version,
            "component_count": self.component_count,
            "files_checked": self.files_checked,
            "hash_ok": self.hash_ok,
            "summary": self.summary(),
            "libraries": [c.to_dict() for c in self.libraries],
            "components": [c.to_dict() for c in self.components],
        }


@dataclass
class UpdateResult:
    ok: bool
    status: str
    message: str = ""
    from_version: str = ""
    to_version: str = ""
    release_date: str = ""
    steps: List[str] = field(default_factory=list)
    sbom_report: Optional[SbomReport] = None
    branding: Dict[str, Any] = field(default_factory=dict)

    def add(self, line: str) -> None:
        self.steps.append(line)