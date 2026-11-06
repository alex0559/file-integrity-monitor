# -*- coding: utf-8 -*-
"""Проверка подписи манифеста (Ed25519, при необходимости RSA-SHA256)."""

from __future__ import annotations

import base64
import json
import re
from pathlib import Path
from typing import Any, Dict, Optional, Union


class SignatureError(Exception):
    pass


class SignatureVerifier:
    def __init__(self, public_key_path: Union[str, Path]) -> None:
        self.public_key_path = Path(public_key_path)
        if not self.public_key_path.is_file():
            raise SignatureError(
                f"Публичный ключ обновлений не найден: {self.public_key_path}"
            )
        self._pem = self.public_key_path.read_bytes()

    @staticmethod
    def _canonical_payload(data: Dict[str, Any]) -> bytes:
        """Канонический JSON без поля signature — то, что подписываем."""
        payload = {k: v for k, v in data.items() if k != "signature"}
        return json.dumps(payload, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode(
            "utf-8"
        )

    @staticmethod
    def _decode_sig(sig_b64: str) -> bytes:
        s = (sig_b64 or "").strip()
        s = re.sub(r"\s+", "", s)
        if not s:
            raise SignatureError("Подпись манифеста пуста")
        pad = (-len(s)) % 4
        if pad:
            s += "=" * pad
        try:
            return base64.b64decode(s, validate=False)
        except Exception as e:
            raise SignatureError(f"Некорректный base64 подписи: {e}") from e

    def verify_manifest_dict(self, data: Dict[str, Any]) -> None:
        sig_b64 = str(data.get("signature") or "")
        payload = self._canonical_payload(data)
        sig = self._decode_sig(sig_b64)
        self._verify(payload, sig)

    def verify_raw_with_detached(
        self, payload: bytes, signature_b64: str
    ) -> None:
        sig = self._decode_sig(signature_b64)
        self._verify(payload, sig)

    def _verify(self, payload: bytes, signature: bytes) -> None:
        # 1) Ed25519 (cryptography)
        err_ed = None
        try:
            from cryptography.hazmat.primitives import serialization
            from cryptography.hazmat.primitives.asymmetric.ed25519 import (
                Ed25519PublicKey,
            )
            from cryptography.exceptions import InvalidSignature

            key = serialization.load_pem_public_key(self._pem)
            if isinstance(key, Ed25519PublicKey):
                try:
                    key.verify(signature, payload)
                    return
                except InvalidSignature as e:
                    raise SignatureError("Подпись манифеста недействительна (Ed25519)") from e
        except SignatureError:
            raise
        except Exception as e:
            err_ed = e

        # 2) RSA-PSS / PKCS1 v1.5 SHA-256
        try:
            from cryptography.hazmat.primitives import hashes, serialization
            from cryptography.hazmat.primitives.asymmetric import padding, rsa
            from cryptography.exceptions import InvalidSignature

            key = serialization.load_pem_public_key(self._pem)
            if isinstance(key, rsa.RSAPublicKey):
                try:
                    key.verify(
                        signature,
                        payload,
                        padding.PSS(
                            mgf=padding.MGF1(hashes.SHA256()),
                            salt_length=padding.PSS.MAX_LENGTH,
                        ),
                        hashes.SHA256(),
                    )
                    return
                except InvalidSignature:
                    pass
                try:
                    key.verify(
                        signature,
                        payload,
                        padding.PKCS1v15(),
                        hashes.SHA256(),
                    )
                    return
                except InvalidSignature as e:
                    raise SignatureError("Подпись манифеста недействительна (RSA)") from e
        except SignatureError:
            raise
        except Exception as e:
            raise SignatureError(
                f"Не удалось проверить подпись. Ed25519: {err_ed}; RSA: {e}"
            ) from e

        raise SignatureError(
            "Публичный ключ не Ed25519/RSA или подпись не совпала. "
            f"Детали: {err_ed}"
        )