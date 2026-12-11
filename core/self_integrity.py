# -*- coding: utf-8 -*-
"""Самопроверка целостности (SHA-256) и подлинности (ECDSA-P256) ПО."""

from __future__ import annotations

import hashlib
import json
import logging
from pathlib import Path

_log = logging.getLogger(__name__)
from typing import Any, Dict, List, Optional, Union

from core.paths import project_root

ROOT = project_root()


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def _norm_key(p: Union[str, Path]) -> str:
    """Ключ в эталоне: относительный путь от ROOT, через /."""
    path = Path(p)
    try:
        rel = path.resolve().relative_to(ROOT.resolve())
        return str(rel).replace("\\", "/")
    except Exception:
        return str(p).replace("\\", "/")


class SelfIntegrityChecker:
    def __init__(
        self,
        files: Optional[List[str]] = None,
        hashes_file: str = "keys/baseline_hashes.json",
        public_key_path: str = "keys/public.pem",
        signatures_dir: str = "keys/signatures",
        algorithm: str = "sha256",
    ) -> None:
        self.algorithm = algorithm
        if files:
            self.files = []
            for f in files:
                p = Path(f)
                self.files.append(p if p.is_absolute() else ROOT / p)
        else:
            self.files = [
                ROOT / "main.py",
                ROOT / "gui_app.py",
                ROOT / "integrity_core.py",
                ROOT / "core" / "models.py",
                ROOT / "core" / "database.py",
                ROOT / "core" / "config_manager.py",
                ROOT / "core" / "logger.py",
                ROOT / "core" / "log_analyzer.py",
                ROOT / "core" / "version.py",
                ROOT / "core" / "self_integrity.py",
                ROOT / "core" / "baseline_store.py",
                ROOT / "core" / "security_scan.py",
            ]

        def _p(v: str) -> Path:
            p = Path(v)
            return p if p.is_absolute() else ROOT / p

        self.hashes_file = _p(hashes_file)
        self.public_key_path = _p(public_key_path)
        self.signatures_dir = _p(signatures_dir)

    def _load_hashes(self) -> Dict[str, str]:
        if not self.hashes_file.exists():
            return {}
        data = json.loads(self.hashes_file.read_text(encoding="utf-8"))
        # нормализуем ключи
        out = {}
        for k, v in data.items():
            out[_norm_key(k) if ":" in k or "\\" in k else k.replace("\\", "/")] = v
            # также абсолютный -> относительный
            try:
                pk = Path(k)
                if pk.is_absolute():
                    out[_norm_key(pk)] = v
            except Exception as exc:
                _log.debug("пропущено исключение: %s", exc)
            out[k.replace("\\", "/")] = v
        return out

    def check_integrity(self) -> Dict[str, Any]:
        baseline = self._load_hashes()
        if not baseline:
            return {
                "ok": False,
                "error": f"Нет эталона хешей: {self.hashes_file}. "
                f"Запустите: python tools/build_baseline.py",
                "files": [],
            }

        files_out: List[Dict[str, Any]] = []
        ok_all = True
        for path in self.files:
            path = Path(path)
            key = _norm_key(path)
            entry: Dict[str, Any] = {"path": str(path), "key": key}

            if not path.exists():
                entry["status"] = "missing"
                ok_all = False
            elif key not in baseline and str(path) not in baseline:
                # поиск по окончанию имени
                found = None
                for bk, bv in baseline.items():
                    if bk.endswith(path.name) or bk.replace("\\", "/").endswith(
                        key
                    ):
                        found = bv
                        break
                if found is None:
                    entry["status"] = "not_in_baseline"
                    ok_all = False
                else:
                    cur = _sha256_file(path)
                    if cur == found:
                        entry["status"] = "ok"
                    else:
                        entry["status"] = "modified"
                        ok_all = False
            else:
                expected = baseline.get(key) or baseline.get(str(path))
                cur = _sha256_file(path)
                if cur == expected:
                    entry["status"] = "ok"
                else:
                    entry["status"] = "modified"
                    entry["expected"] = expected
                    entry["actual"] = cur
                    ok_all = False
            files_out.append(entry)

        return {"ok": ok_all, "files": files_out, "error": None}

    def check_authenticity(self) -> Dict[str, Any]:
        try:
            from cryptography.hazmat.primitives import hashes, serialization
            from cryptography.hazmat.primitives.asymmetric import ec
            from cryptography.hazmat.backends import default_backend
            from cryptography.exceptions import InvalidSignature
        except ImportError:
            return {
                "ok": False,
                "error": "Нет cryptography",
                "files": [],
            }

        if not self.public_key_path.exists():
            return {
                "ok": False,
                "error": f"Нет ключа: {self.public_key_path}",
                "files": [],
            }

        pub = serialization.load_pem_public_key(
            self.public_key_path.read_bytes(), backend=default_backend()
        )

        files_out: List[Dict[str, Any]] = []
        ok_all = True
        for path in self.files:
            path = Path(path)
            key = _norm_key(path)
            sig_name = key.replace("/", "_") + ".sig"
            sig_path = self.signatures_dir / sig_name
            entry: Dict[str, Any] = {"path": str(path)}

            if not path.exists():
                entry["status"] = "missing"
                ok_all = False
            elif not sig_path.exists():
                entry["status"] = "no_signature"
                ok_all = False
            else:
                try:
                    pub.verify(
                        sig_path.read_bytes(),
                        path.read_bytes(),
                        ec.ECDSA(hashes.SHA256()),
                    )
                    entry["status"] = "valid"
                except InvalidSignature:
                    entry["status"] = "invalid_signature"
                    ok_all = False
                except Exception as e:
                    entry["status"] = "error"
                    entry["error"] = str(e)
                    ok_all = False
            files_out.append(entry)

        return {"ok": ok_all, "files": files_out, "error": None}

    def full_check(self) -> Dict[str, Any]:
        integ = self.check_integrity()
        auth = self.check_authenticity()
        return {
            "ok": bool(integ.get("ok")) and bool(auth.get("ok")),
            "integrity": integ,
            "authenticity": auth,
        }