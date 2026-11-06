# -*- coding: utf-8 -*-
"""FileSource — локальный источник обновления (офлайн)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict, Optional, Tuple

from core.updater.models import Manifest


class FileSource:
    """Читает manifest.json и ищет package zip / sbom рядом."""

    def __init__(self, manifest_path: Path) -> None:
        self.manifest_path = Path(manifest_path).resolve()
        if not self.manifest_path.is_file():
            raise FileNotFoundError(f"Манифест не найден: {self.manifest_path}")
        self.base_dir = self.manifest_path.parent

    def load_manifest(self) -> Tuple[Manifest, bytes, Dict[str, Any]]:
        raw_bytes = self.manifest_path.read_bytes()
        data = json.loads(raw_bytes.decode("utf-8"))
        if not isinstance(data, dict):
            raise ValueError("manifest.json: ожидается JSON-объект")
        # Подпись может быть в поле signature или в manifest.sig
        if not data.get("signature"):
            sig_file = self.manifest_path.with_suffix(self.manifest_path.suffix + ".sig")
            if not sig_file.is_file():
                sig_file = self.base_dir / "manifest.sig"
            if sig_file.is_file():
                data["signature"] = sig_file.read_text(encoding="utf-8").strip()
        manifest = Manifest.from_dict(data)
        if not manifest.version:
            raise ValueError("В манифесте нет version")
        return manifest, raw_bytes, data

    def resolve_package(self, manifest: Manifest) -> Path:
        candidates = []
        name = (manifest.package_path or manifest.package_url or "").strip()
        if name:
            p = Path(name)
            if not p.is_absolute():
                candidates.append(self.base_dir / p)
            else:
                candidates.append(p)
            candidates.append(self.base_dir / Path(name).name)
        # Типичные имена
        if manifest.version:
            candidates.append(
                self.base_dir / f"SecureClient-{manifest.version}-win-x64.zip"
            )
            candidates.append(self.base_dir / f"package-{manifest.version}.zip")
        candidates.append(self.base_dir / "package.zip")

        for c in candidates:
            try:
                if c.is_file():
                    return c.resolve()
            except Exception:
                continue
        raise FileNotFoundError(
            "Пакет обновления (.zip) не найден рядом с манифестом. "
            f"Искали: {name or 'package.zip'}"
        )

    def resolve_sbom(self, manifest: Manifest) -> Optional[Path]:
        name = (manifest.sbom.path or manifest.sbom.url or "").strip()
        candidates = []
        if name:
            p = Path(name)
            if not p.is_absolute():
                candidates.append(self.base_dir / p)
            else:
                candidates.append(p)
            candidates.append(self.base_dir / Path(name).name)
        candidates.append(self.base_dir / "sbom.json")
        candidates.append(self.base_dir / "bom.json")
        for c in candidates:
            try:
                if c.is_file():
                    return c.resolve()
            except Exception:
                continue
        return None