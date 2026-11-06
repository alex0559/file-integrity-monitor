# -*- coding: utf-8 -*-
"""Генерация пары Ed25519 для подписи манифестов обновлений."""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
KEYS = ROOT / "keys"
KEYS.mkdir(parents=True, exist_ok=True)

PRIV = KEYS / "update_private.pem"
PUB = KEYS / "update_public.pem"


def main() -> int:
    try:
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    except ImportError:
        print("Установите: pip install cryptography")
        return 1

    if PRIV.exists() or PUB.exists():
        ans = input("Ключи уже есть. Перезаписать? [y/N]: ").strip().lower()
        if ans not in ("y", "yes", "д", "да"):
            print("Отмена.")
            return 0

    key = Ed25519PrivateKey.generate()
    priv_pem = key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    pub_pem = key.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    PRIV.write_bytes(priv_pem)
    PUB.write_bytes(pub_pem)
    print(f"OK private: {PRIV}")
    print(f"OK public:  {PUB}")
    print("Приватный ключ НЕ вкладывать в клиент — только tools/издатель.")
    return 0


if __name__ == "__main__":
    sys.exit(main())