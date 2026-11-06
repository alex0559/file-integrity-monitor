# -*- coding: utf-8 -*-
"""
Сборка офлайн-пакета обновления (Вариант Б):
  - берёт dist/SecureClient (после build_exe.py)
  - zip + sbom.json + подписанный manifest.json
"""

from __future__ import annotations

import argparse
import hashlib
import json
import shutil
import subprocess
import sys
import zipfile
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DIST_APP = ROOT / "dist" / "SecureClient"


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        while True:
            c = f.read(1024 * 1024)
            if not c:
                break
            h.update(c)
    return h.hexdigest()


def _library_components() -> list:
    try:
        from importlib.metadata import PackageNotFoundError, version as pkg_version
    except Exception:
        return []
    out = []
    for name in ("cryptography",):
        try:
            ver = pkg_version(name)
        except PackageNotFoundError:
            continue
        except Exception:
            continue
        out.append(
            {
                "type": "library",
                "name": name,
                "version": ver,
                "purl": f"pkg:pypi/{name}@{ver}",
            }
        )
    return out


def _branding_for(version: str) -> dict:
    parts = [int(x) for x in __import__("re").findall(r"\d+", version or "0")[:2]]
    while len(parts) < 2:
        parts.append(0)
    if tuple(parts) >= (1, 3):
        return {
            "theme": "amethyst",
            "name": f"Сборка {version} — Аметист",
        }
    if tuple(parts) >= (1, 2):
        return {
            "theme": "emerald",
            "name": f"Сборка {version} — Изумруд",
        }
    return {"theme": "slate", "name": f"Сборка {version} — Базовая"}


def build_sbom_from_zip_root(payload_dir: Path, sbom_path: Path, version: str) -> str:
    components = _library_components()
    for f in sorted(payload_dir.rglob("*")):
        if not f.is_file():
            continue
        rel = f.relative_to(payload_dir).as_posix()
        # не раздуваем SBOM на всё _internal слишком сильно — берём верхний уровень + exe
        # для практики: все файлы OK, но можно ограничить
        components.append(
            {
                "type": "file",
                "name": rel,
                "version": version,
                "hashes": [{"alg": "SHA-256", "content": sha256_file(f)}],
                "properties": [{"name": "path", "value": rel}],
            }
        )
        # лимит для скорости (первые 80 файлов + всегда exe)
        if len(components) >= 80:
            break

    # гарантируем exe в SBOM
    exe = payload_dir / "SecureClient.exe"
    if exe.is_file():
        rel = "SecureClient.exe"
        digest = sha256_file(exe)
        if not any(c.get("name") == rel for c in components):
            components.append(
                {
                    "type": "file",
                    "name": rel,
                    "version": version,
                    "hashes": [{"alg": "SHA-256", "content": digest}],
                    "properties": [{"name": "path", "value": rel}],
                }
            )

    doc = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "version": 1,
        "metadata": {
            "timestamp": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
            "component": {
                "type": "application",
                "name": "SecureClient",
                "version": version,
            },
        },
        "components": components,
    }
    sbom_path.write_text(
        json.dumps(doc, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    return sha256_file(sbom_path)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--version", default="1.2.0")
    ap.add_argument("--min-supported", default="1.0.0")
    ap.add_argument("--out", type=Path, default=None)
    ap.add_argument(
        "--source",
        type=Path,
        default=DIST_APP,
        help="каталог onedir-сборки (по умолчанию dist/SecureClient)",
    )
    ap.add_argument(
        "--demo",
        action="store_true",
        help="старый demo-пакет без dist (для быстрых тестов)",
    )
    ap.add_argument("--no-sign", action="store_true")
    args = ap.parse_args()

    ver = args.version
    out = args.out or (ROOT / "release" / ver)
    out.mkdir(parents=True, exist_ok=True)

    payload_dir = out / "_payload"
    if payload_dir.exists():
        shutil.rmtree(payload_dir)
    payload_dir.mkdir(parents=True)

    src = Path(args.source)
    if args.demo or not src.is_dir():
        if not args.demo and not src.is_dir():
            print(f"Нет сборки: {src}")
            print("Сначала: python tools\\build_exe.py")
            print("Или флаг --demo для учебного мини-пакета")
            return 1
        # demo fallback
        (payload_dir / "README.txt").write_text(
            f"SecureClient demo update {ver}\n", encoding="utf-8"
        )
        (payload_dir / "app_info.json").write_text(
            json.dumps({"name": "SecureClient", "version": ver}, indent=2),
            encoding="utf-8",
        )
        branding = payload_dir / "branding.json"
        branding.write_text(
            json.dumps(_branding_for(ver), ensure_ascii=False, indent=2) + "\n",
            encoding="utf-8",
        )
        for rel in ("core/version.py", "config/app_config.json"):
            s = ROOT / rel
            if s.is_file():
                d = payload_dir / rel
                d.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(s, d)
        print("Режим: DEMO payload")
    else:
        print(f"Источник: {src}")
        # копируем onedir целиком
        shutil.copytree(src, payload_dir, dirs_exist_ok=True)
        branding = payload_dir / "branding.json"
        branding.write_text(
            json.dumps(_branding_for(ver), ensure_ascii=False, indent=2) + "\n",
            encoding="utf-8",
        )

    zip_name = f"SecureClient-{ver}-win-x64.zip"
    zip_path = out / zip_name
    if zip_path.exists():
        zip_path.unlink()

    print("Упаковка zip…")
    with zipfile.ZipFile(zip_path, "w", zipfile.ZIP_DEFLATED) as zf:
        for f in payload_dir.rglob("*"):
            if f.is_file():
                zf.write(f, f.relative_to(payload_dir).as_posix())

    pkg_sha = sha256_file(zip_path)
    pkg_size = zip_path.stat().st_size

    sbom_path = out / "sbom.json"
    print("SBOM…")
    sbom_sha = build_sbom_from_zip_root(payload_dir, sbom_path, ver)

    manifest = {
        "version": ver,
        "min_supported": args.min_supported,
        "release_date": datetime.now().strftime("%Y-%m-%d"),
        "os": "win",
        "arch": "x64",
        "package_path": zip_name,
        "package_size": pkg_size,
        "package_sha256": pkg_sha,
        "sbom": {
            "format": "CycloneDX",
            "path": "sbom.json",
            "sha256": sbom_sha,
        },
        "critical": False,
    }
    man_path = out / "manifest.json"
    man_path.write_text(
        json.dumps(manifest, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )

    shutil.rmtree(payload_dir, ignore_errors=True)

    print(f"ZIP:      {zip_path} ({pkg_size} bytes)")
    print(f"SHA-256:  {pkg_sha}")
    print(f"SBOM:     {sbom_path}")
    print(f"Manifest: {man_path}")

    if not args.no_sign:
        sign_py = ROOT / "tools" / "sign_manifest.py"
        priv = ROOT / "keys" / "update_private.pem"
        if not priv.is_file():
            print("Нет keys/update_private.pem — python tools\\gen_update_keys.py")
            return 1
        r = subprocess.call(
            [sys.executable, str(sign_py), str(man_path), "--key", str(priv)]
        )
        if r != 0:
            return r

    print("\nГотово. В GUI укажите:")
    print(f"  {man_path}")
    return 0


if __name__ == "__main__":
    sys.exit(main())