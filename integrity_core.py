"""
integrity_core.py
Средство контроля целостности: базовый класс + наследование.
Вместо client_id — пользователь (added_by), привязка к аутентификации.
"""

from __future__ import annotations

import hashlib
import json
import os
from abc import ABC, abstractmethod
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Set


def _utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


class BaseIntegrityChecker(ABC):
    """Абстрактный базовый класс средства контроля целостности."""

    SUPPORTED_ALGORITHMS = {
        "md5": hashlib.md5,
        "sha1": hashlib.sha1,
        "sha256": hashlib.sha256,
        "sha512": hashlib.sha512,
        "blake2b": hashlib.blake2b,
        "blake2s": hashlib.blake2s,
    }

    def __init__(
        self,
        algorithm: str = "sha256",
        chunk_size: int = 8192,
        baseline_path: str = "baseline.json",
        current_user: str = "system",
        db_store=None,
    ):
        algorithm = algorithm.lower()
        if algorithm not in self.SUPPORTED_ALGORITHMS:
            raise ValueError(
                f"Алгоритм '{algorithm}' не поддерживается. "
                f"Доступны: {list(self.SUPPORTED_ALGORITHMS)}"
            )

        self.algorithm = algorithm
        self.chunk_size = chunk_size
        self.baseline_path = baseline_path
        self.current_user = current_user
        self.db_store = db_store

        self.baseline: Dict[str, Dict[str, Any]] = {}
        self.last_check_results: List[Dict[str, Any]] = []
        self.created_at = _utc_now()

        self.load_baseline()

    def _get_hasher(self):
        return self.SUPPORTED_ALGORITHMS[self.algorithm]()

    def hash_data(self, data: bytes) -> str:
        h = self._get_hasher()
        h.update(data)
        return h.hexdigest()

    def hash_file(self, file_path: str | Path) -> str:
        path = Path(file_path)
        if not path.is_file():
            raise FileNotFoundError(f"Файл не найден: {path}")
        h = self._get_hasher()
        with path.open("rb") as f:
            while chunk := f.read(self.chunk_size):
                h.update(chunk)
        return h.hexdigest()

    def hash_string(self, text: str, encoding: str = "utf-8") -> str:
        return self.hash_data(text.encode(encoding))

    def _make_record(
        self, path: Path, metadata: Optional[Dict] = None
    ) -> Dict[str, Any]:
        stat = path.stat()
        record: Dict[str, Any] = {
            "path": str(path.resolve()),
            "hash": self.hash_file(path),
            "algorithm": self.algorithm,
            "size": stat.st_size,
            "mtime": stat.st_mtime,
            "added_at": _utc_now(),
            "added_by": self.current_user,
        }
        if metadata:
            record["metadata"] = metadata
        return record

    def remove_from_baseline(self, file_path: str | Path) -> bool:
        key = str(Path(file_path).resolve())
        if key in self.baseline:
            del self.baseline[key]
            if self.db_store:
                self.db_store.remove(key)
            return True
        return False

    def save_baseline(self, path: Optional[str] = None) -> None:
        if self.db_store:
            self.db_store.save_all(self.baseline)

        target = path or self.baseline_path
        data = {
            "version": 1,
            "checker_type": self.__class__.__name__,
            "algorithm": self.algorithm,
            "current_user": self.current_user,
            "updated_at": _utc_now(),
            "files": self.baseline,
        }
        with open(target, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=2, ensure_ascii=False)

    def load_baseline(self, path: Optional[str] = None) -> None:
        if self.db_store:
            loaded = self.db_store.load()
            if loaded:
                self.baseline = loaded
                return

        target = path or self.baseline_path
        if not os.path.exists(target):
            self.baseline = {}
            return
        with open(target, "r", encoding="utf-8") as f:
            data = json.load(f)
        self.baseline = data.get("files", {})
        if self.db_store and self.baseline:
            self.db_store.save_all(self.baseline)

    def clear_baseline(self) -> None:
        self.baseline.clear()
        self.last_check_results.clear()
        if self.db_store:
            self.db_store.clear()

    def check_file(self, file_path: str | Path) -> Dict[str, Any]:
        path = Path(file_path).resolve()
        key = str(path)
        result: Dict[str, Any] = {
            "path": key,
            "status": "unknown",
            "current_hash": None,
            "expected_hash": None,
            "algorithm": self.algorithm,
            "checked_at": _utc_now(),
            "details": {},
            "added_by": None,
        }

        if key in self.baseline:
            result["added_by"] = self.baseline[key].get("added_by")

        if not path.exists():
            result["status"] = "missing"
            if key in self.baseline:
                result["expected_hash"] = self.baseline[key]["hash"]
            return result

        if not path.is_file():
            result["status"] = "error"
            result["details"]["error"] = "Не является файлом"
            return result

        try:
            current_hash = self.hash_file(path)
            result["current_hash"] = current_hash
        except Exception as e:
            result["status"] = "error"
            result["details"]["error"] = str(e)
            return result

        if key not in self.baseline:
            result["status"] = "not_in_baseline"
            return result

        expected = self.baseline[key]["hash"]
        result["expected_hash"] = expected

        if current_hash == expected:
            result["status"] = "ok"
        else:
            result["status"] = "modified"
            stat = path.stat()
            result["details"] = {
                "size_now": stat.st_size,
                "size_baseline": self.baseline[key].get("size"),
                "mtime_now": stat.st_mtime,
                "mtime_baseline": self.baseline[key].get("mtime"),
                "baseline_added_by": self.baseline[key].get("added_by"),
            }
        return result

    def get_summary(
        self, results: Optional[List[Dict]] = None
    ) -> Dict[str, int]:
        results = results if results is not None else self.last_check_results
        summary = {
            "total": len(results),
            "ok": 0,
            "modified": 0,
            "missing": 0,
            "not_in_baseline": 0,
            "error": 0,
            "unknown": 0,
        }
        for r in results:
            status = r.get("status", "unknown")
            if status in summary:
                summary[status] += 1
            else:
                summary["unknown"] += 1
        return summary

    def set_algorithm(self, algorithm: str) -> None:
        alg = algorithm.lower()
        if alg not in self.SUPPORTED_ALGORITHMS:
            raise ValueError(f"Неподдерживаемый алгоритм: {algorithm}")
        self.algorithm = alg

    def set_user(self, username: str) -> None:
        self.current_user = username
        if self.db_store is not None:
            self.db_store.user = username

    @abstractmethod
    def add_target(
        self, target: str | Path, metadata: Optional[Dict] = None
    ) -> int:
        ...

    @abstractmethod
    def check_all(self) -> List[Dict[str, Any]]:
        ...

    def __repr__(self) -> str:
        return (
            f"{self.__class__.__name__}(algorithm={self.algorithm!r}, "
            f"files_in_baseline={len(self.baseline)}, "
            f"user={self.current_user!r})"
        )


class FileIntegrityChecker(BaseIntegrityChecker):
    """Контроль целостности отдельных файлов."""

    def add_target(
        self, target: str | Path, metadata: Optional[Dict] = None
    ) -> int:
        path = Path(target).resolve()
        if not path.is_file():
            raise FileNotFoundError(f"Ожидался файл: {path}")

        record = self._make_record(path, metadata)
        self.baseline[str(path)] = record
        if self.db_store:
            self.db_store.save_record(record)
        return 1

    def add_files(self, files: List[str | Path]) -> int:
        count = 0
        for f in files:
            try:
                count += self.add_target(f)
            except FileNotFoundError:
                continue
        return count

    def check_all(self) -> List[Dict[str, Any]]:
        results = [self.check_file(p) for p in list(self.baseline.keys())]
        self.last_check_results = results
        return results


class DirectoryIntegrityChecker(BaseIntegrityChecker):
    """Контроль целостности директорий (рекурсивно)."""

    def __init__(
        self,
        algorithm: str = "sha256",
        chunk_size: int = 8192,
        baseline_path: str = "baseline.json",
        current_user: str = "system",
        db_store=None,
        excluded_extensions: Optional[Set[str]] = None,
        excluded_names: Optional[Set[str]] = None,
    ):
        super().__init__(
            algorithm,
            chunk_size,
            baseline_path,
            current_user,
            db_store,
        )
        self.excluded_extensions = excluded_extensions or {
            ".tmp",
            ".log",
            ".pyc",
            ".swp",
            ".bak",
        }
        self.excluded_names = excluded_names or {
            "__pycache__",
            ".git",
            ".svn",
            ".idea",
            "node_modules",
            "baseline.json",
        }

    def _is_excluded(self, path: Path) -> bool:
        if path.name in self.excluded_names:
            return True
        if path.suffix.lower() in self.excluded_extensions:
            return True
        return False

    def _iter_files(self, root: Path) -> List[Path]:
        files: List[Path] = []
        for dirpath, dirnames, filenames in os.walk(root):
            dirnames[:] = [
                d for d in dirnames if d not in self.excluded_names
            ]
            for name in filenames:
                p = Path(dirpath) / name
                if not self._is_excluded(p):
                    files.append(p)
        return files

    def add_target(
        self, target: str | Path, metadata: Optional[Dict] = None
    ) -> int:
        root = Path(target).resolve()
        if not root.is_dir():
            raise NotADirectoryError(f"Ожидалась директория: {root}")

        count = 0
        for fpath in self._iter_files(root):
            try:
                record = self._make_record(fpath, metadata)
                record["root_dir"] = str(root)
                self.baseline[str(fpath.resolve())] = record
                if self.db_store:
                    self.db_store.save_record(record)
                count += 1
            except (OSError, PermissionError):
                continue
        return count

    def check_all(self) -> List[Dict[str, Any]]:
        results = [self.check_file(p) for p in list(self.baseline.keys())]
        self.last_check_results = results
        return results

    def add_exclusion(self, ext_or_name: str) -> None:
        if ext_or_name.startswith("."):
            self.excluded_extensions.add(ext_or_name.lower())
        else:
            self.excluded_names.add(ext_or_name)