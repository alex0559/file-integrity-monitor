"""core/baseline_store.py — эталон в SQLite."""

from __future__ import annotations

from typing import Any, Dict, TYPE_CHECKING

if TYPE_CHECKING:
    from core.database import Database


class SqliteBaselineStore:
    def __init__(self, db: "Database", user: str = ""):
        self.db = db
        self.user = user

    def load(self) -> Dict[str, Dict[str, Any]]:
        """Загрузить эталон: {path: record} в формате integrity_core."""
        result: Dict[str, Dict[str, Any]] = {}
        try:
            rows = self.db.list_baseline()
        except Exception:
            return {}
        for row in rows:
            path = row.get("file_path") or row.get("path") or ""
            if not path:
                continue
            result[path] = {
                "path": path,
                "hash": row.get("file_hash") or row.get("hash") or "",
                "algorithm": row.get("algorithm") or "sha256",
                "size": row.get("file_size")
                if row.get("file_size") is not None
                else row.get("size"),
                "added_by": row.get("added_by") or "",
                "added_at": row.get("added_at") or "",
                "mtime": row.get("mtime"),
                "status": row.get("status") or "ok",
            }
            if row.get("root_dir"):
                result[path]["root_dir"] = row["root_dir"]
        return result

    def save_record(self, record: Dict[str, Any]) -> None:
        path = record.get("path") or record.get("file_path") or ""
        if not path:
            return
        file_hash = record.get("hash") or record.get("file_hash") or ""
        algorithm = record.get("algorithm") or "sha256"
        file_size = record.get("size")
        if file_size is None:
            file_size = record.get("file_size") or 0
        added_by = record.get("added_by") or self.user or ""
        self.db.upsert_baseline(
            file_path=path,
            file_hash=file_hash,
            algorithm=algorithm,
            file_size=int(file_size or 0),
            added_by=added_by,
        )

    def remove(self, path: str) -> bool:
        try:
            self.db.delete_baseline(path)
            return True
        except Exception:
            return False

    def clear(self) -> int:
        try:
            rows = self.db.list_baseline()
            n = len(rows)
        except Exception:
            n = 0
        self.db.clear_baseline()
        return n

    def save_all(self, baseline: Dict[str, Dict[str, Any]]) -> None:
        for rec in baseline.values():
            self.save_record(rec)