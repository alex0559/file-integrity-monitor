# -*- coding: utf-8 -*-
"""Сборка эталона целостности ПО + ECDSA-подписи."""

from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

try:
    from cryptography.hazmat.primitives import hashes as crypto_hashes
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.hazmat.backends import default_backend
except ImportError:
    print("Установите: pip install cryptography")
    sys.exit(1)

KEYS = ROOT / "keys"
SIG_DIR = KEYS / "signatures"
HASHES_FILE = KEYS / "baseline_hashes.json"
PRIV = KEYS / "private.pem"
PUB = KEYS / "public.pem"

FILES = [
    "main.py",
    "gui_app.py",
    "integrity_core.py",
    "core/models.py",
    "core/database.py",
    "core/config_manager.py",
    "core/logger.py",
    "core/log_analyzer.py",
    "core/version.py",
    "core/self_integrity.py",
    "core/baseline_store.py",
    "core/updater/models.py",
    "core/updater/updater.py",
    "core/updater/sbom.py",
    "core/updater/signature.py",
    "core/themes.py",
    "core/auth_service.py",
    "core/device_fingerprint.py",
    "core/paths.py",
    "core/security_scan.py",
]


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def main() -> None:
    KEYS.mkdir(parents=True, exist_ok=True)
    SIG_DIR.mkdir(parents=True, exist_ok=True)

    if not PRIV.exists() or not PUB.exists():
        key = ec.generate_private_key(ec.SECP256R1(), default_backend())
        PRIV.write_bytes(
            key.private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.PKCS8,
                encryption_algorithm=serialization.NoEncryption(),
            )
        )
        PUB.write_bytes(
            key.public_key().public_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PublicFormat.SubjectPublicKeyInfo,
            )
        )
        print("keys generated:", PRIV.name, PUB.name)

    private_key = serialization.load_pem_private_key(
        PRIV.read_bytes(), password=None, backend=default_backend()
    )

    file_hashes = {}
    for rel in FILES:
        path = ROOT / rel
        if not path.exists():
            print("SKIP missing:", path)
            continue

        digest = sha256_file(path)
        key_name = rel.replace("\\", "/")
        file_hashes[key_name] = digest

        signature = private_key.sign(
            path.read_bytes(),
            ec.ECDSA(crypto_hashes.SHA256()),
        )
        sig_name = key_name.replace("/", "_") + ".sig"
        (SIG_DIR / sig_name).write_bytes(signature)
        print("OK", key_name, digest[:16] + "...")

    HASHES_FILE.write_text(
        json.dumps(file_hashes, ensure_ascii=False, indent=2),
        encoding="utf-8",
    )
    print("written", HASHES_FILE)
    print("DONE, files:", len(file_hashes))


if __name__ == "__main__":
    main()