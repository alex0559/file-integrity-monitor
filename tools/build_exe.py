# -*- coding: utf-8 -*-
"""Сборка SecureClient (PyInstaller --onedir --windowed)."""

from __future__ import annotations

import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DIST = ROOT / "dist" / "SecureClient"
NAME = "SecureClient"


def main() -> int:
    try:
        import PyInstaller  # noqa: F401
    except ImportError:
        print("Ставьте: pip install pyinstaller")
        return 1

    # данные внутри _internal (корень frozen-приложения)
    add_data = [
        (ROOT / "config", "config"),
        (ROOT / "keys" / "update_public.pem", "keys"),
    ]
    for extra in (
        ROOT / "keys" / "public.pem",
        ROOT / "keys" / "baseline_hashes.json",
    ):
        if extra.is_file():
            add_data.append((extra, "keys"))
    sig_dir = ROOT / "keys" / "signatures"
    if sig_dir.is_dir():
        add_data.append((sig_dir, "keys/signatures"))

    # исходники, которые сверяет самопроверка целостности
    cfg_path = ROOT / "config" / "app_config.json"
    if cfg_path.is_file():
        import json

        cfg = json.loads(cfg_path.read_text(encoding="utf-8"))
        for rel in (cfg.get("self_check") or {}).get("files") or []:
            src = ROOT / rel
            if src.is_file():
                add_data.append((src, str(Path(rel).parent)))

    # анализатор SAST/SCA: core.security_scan ищет его как каталог в поставке
    sastsca = ROOT / "tools" / "sastsca"
    if sastsca.is_dir():
        for src in sorted(sastsca.rglob("*.py")):
            if "__pycache__" in src.parts:
                continue
            dest = "tools/sastsca/" + src.parent.relative_to(sastsca).as_posix()
            add_data.append((src, dest.rstrip("/")))
        yml = sastsca / ".sastsca.yml"
        if yml.is_file():
            add_data.append((yml, "tools/sastsca"))

    # манифесты зависимостей: без них SCA/SBOM работают вхолостую (SCA: no-manifests)
    for name in ("requirements.txt", "package.json", "pyproject.toml"):
        src = ROOT / name
        if src.is_file():
            add_data.append((src, "."))

    cmd = [
        sys.executable,
        "-m",
        "PyInstaller",
        "--noconfirm",
        "--clean",
        "--onedir",
        "--windowed",
        f"--name={NAME}",
        f"--distpath={ROOT / 'dist'}",
        f"--workpath={ROOT / 'build'}",
        f"--specpath={ROOT / 'build'}",
        "--paths",
        str(ROOT),
        "--hidden-import",
        "cryptography",
        "--collect-submodules",
        "cryptography",
        "--hidden-import",
        "yaml",
    ]
    for src, dest in add_data:
        if not Path(src).exists():
            continue
        # Windows: путь;путь_в_bundle
        cmd += ["--add-data", f"{src}{chr(59)}{dest}"]

    cmd.append(str(ROOT / "main.py"))

    print("Команда:\n ", " ".join(cmd))
    r = subprocess.call(cmd, cwd=str(ROOT))
    if r != 0:
        return r

    exe = DIST / f"{NAME}.exe"
    if not exe.is_file():
        print("EXE не найден:", exe)
        return 1

    # data/logs рядом с exe (пустые)
    (DIST / "data").mkdir(exist_ok=True)
    (DIST / "logs").mkdir(exist_ok=True)

    # скопировать update public key если add-data не сработал
    keys_dst = DIST / "keys"
    keys_dst.mkdir(exist_ok=True)
    pub = ROOT / "keys" / "update_public.pem"
    if pub.is_file():
        shutil.copy2(pub, keys_dst / "update_public.pem")

    print("\nГотово:")
    print(f"  {exe}")
    print("Запуск: двойной клик по SecureClient.exe")
    print("Папку dist\\SecureClient переносить ЦЕЛИКОМ (_internal + exe).")
    return 0


if __name__ == "__main__":
    sys.exit(main())