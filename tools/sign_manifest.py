# -*- coding: utf-8 -*-
"""Подпись manifest.json приватным Ed25519-ключом (поле signature)."""

from __future__ import annotations

import argparse
import base64
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_PRIV = ROOT / "keys" / "update_private.pem"


def canonical(data: dict) -> bytes:
    payload = {k: v for k, v in data.items() if k != "signature"}
    return json.dumps(
        payload, ensure_ascii=False, sort_keys=True, separators=(",", ":")
    ).encode("utf-8")


def sign_file(manifest_path: Path, private_key_path: Path) -> None:
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    data = json.loads(manifest_path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise SystemExit("manifest должен быть JSON-объектом")

    pem = private_key_path.read_bytes()
    key = serialization.load_pem_private_key(pem, password=None)
    if not isinstance(key, Ed25519PrivateKey):
        raise SystemExit("Ожидается Ed25519 private key")

    payload = canonical(data)
    sig = key.sign(payload)
    data["signature"] = base64.b64encode(sig).decode("ascii")
    manifest_path.write_text(
        json.dumps(data, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )
    # detached
    sig_path = manifest_path.with_suffix(manifest_path.suffix + ".sig")
    sig_path.write_text(data["signature"] + "\n", encoding="utf-8")
    print(f"Подписано: {manifest_path}")
    print(f"Detached:  {sig_path}")


def main() -> int:
    p = argparse.ArgumentParser(description="Подпись manifest.json")
    p.add_argument("manifest", type=Path, help="путь к manifest.json")
    p.add_argument(
        "--key",
        type=Path,
        default=DEFAULT_PRIV,
        help="приватный ключ PEM",
    )
    args = p.parse_args()
    if not args.manifest.is_file():
        print(f"Нет файла: {args.manifest}")
        return 1
    if not args.key.is_file():
        print(f"Нет ключа: {args.key}  (python tools\\gen_update_keys.py)")
        return 1
    sign_file(args.manifest, args.key)
    return 0


if __name__ == "__main__":
    sys.exit(main())