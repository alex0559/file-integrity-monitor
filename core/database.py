# -*- coding: utf-8 -*-
"""
SQLite: пользователи (PBKDF2 + salt), эталон, события ИБ, проверки,
аудит обновлений ПО (update_audit).
Потокобезопасность: check_same_thread=False + threading.Lock.
Пароли: bytearray → хеш → затирание нулями.
"""

from __future__ import annotations

import hashlib
import hmac
import logging
import secrets
import sqlite3
import threading
from pathlib import Path
from typing import Any, Dict, List, Optional, Union

try:
    from core.models import now_str, get_host_ip
except Exception:
    from datetime import datetime

    def now_str() -> str:
        return datetime.now().strftime("%Y-%m-%d %H:%M:%S.%f")[:-3]

    def get_host_ip() -> str:
        return "127.0.0.1"


from core.paths import project_root

ROOT = project_root()
DATA_DIR = ROOT / "data"
DATA_DIR.mkdir(parents=True, exist_ok=True)
DB_PATH = DATA_DIR / "integrity.db"

# Совпадает с AuthService
PBKDF2_ITERATIONS = 200_000

_log = logging.getLogger(__name__)

# Миграции схемы: статические DDL-операторы, имена таблиц и колонок не собираются из данных
_COLUMN_MIGRATIONS = (
    ("users", "login", "ALTER TABLE users ADD COLUMN login TEXT"),
    ("users", "device_id", "ALTER TABLE users ADD COLUMN device_id TEXT"),
    ("users", "last_seen", "ALTER TABLE users ADD COLUMN last_seen TEXT"),
    (
        "users",
        "failed_attempts",
        "ALTER TABLE users ADD COLUMN failed_attempts INTEGER NOT NULL DEFAULT 0",
    ),
    ("users", "locked_until", "ALTER TABLE users ADD COLUMN locked_until TEXT"),
    ("update_audit", "ts", "ALTER TABLE update_audit ADD COLUMN ts TEXT"),
    ("update_audit", "user_id", "ALTER TABLE update_audit ADD COLUMN user_id INTEGER"),
)

# Имя колонки пароля зависит от версии схемы: запрос берётся из словаря констант
_PW_SET_WITH_SALT = {
    "password_hash": "UPDATE users SET password_hash=?, salt=? WHERE username=?",
    "password": "UPDATE users SET password=?, salt=? WHERE username=?",
}
_PW_SET = {
    "password_hash": "UPDATE users SET password_hash=? WHERE username=?",
    "password": "UPDATE users SET password=? WHERE username=?",
}


def secure_wipe(buf: Optional[Union[bytearray, memoryview]]) -> None:
    if buf is None:
        return
    try:
        if isinstance(buf, memoryview):
            if not buf.readonly:
                for i in range(len(buf)):
                    buf[i] = 0
            return
        for i in range(len(buf)):
            buf[i] = 0
    except Exception as exc:
        _log.debug("пропущено исключение: %s", exc)


def _password_to_buf(password: Union[str, bytes, bytearray, None]) -> bytearray:
    if password is None:
        return bytearray()
    if isinstance(password, bytearray):
        return password
    if isinstance(password, bytes):
        return bytearray(password)
    return bytearray(str(password).encode("utf-8"))


def _pbkdf2_hash(pw_buf: bytearray, salt: str) -> str:
    dk = hashlib.pbkdf2_hmac(
        "sha256",
        bytes(pw_buf),
        salt.encode("utf-8"),
        PBKDF2_ITERATIONS,
        dklen=32,
    )
    return dk.hex()


def _hash_with_salt_legacy(password: str, salt: str) -> str:
    raw = (str(salt) + str(password)).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def hash_password(password: str, salt: Optional[str] = None) -> str:
    """Совместимость: при наличии salt — PBKDF2, иначе sha256(password)."""
    buf = _password_to_buf(password)
    try:
        if salt:
            return _pbkdf2_hash(buf, salt)
        return hashlib.sha256(bytes(buf)).hexdigest()
    finally:
        secure_wipe(buf)


def _new_salt() -> str:
    return secrets.token_hex(16)


def _resolve_db_path(path: Optional[Union[str, Path]] = None) -> Path:
    if path is None or str(path).strip() == "":
        return DB_PATH
    p = Path(path)
    if not p.is_absolute():
        p = ROOT / p
    p.parent.mkdir(parents=True, exist_ok=True)
    return p


class Database:
    def __init__(self, path: Optional[Union[str, Path]] = None) -> None:
        self.path = _resolve_db_path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.conn = sqlite3.connect(str(self.path), check_same_thread=False)
        self.conn.row_factory = sqlite3.Row
        self._lock = threading.Lock()
        self._init_schema()
        self._cols = self._user_columns()
        self._ensure_admin()

    # =========================================================================
    # schema
    # =========================================================================
    def _user_columns(self) -> List[str]:
        with self._lock:
            return [r[1] for r in self.conn.execute("PRAGMA table_info(users)")]

    @staticmethod
    def _table_columns(conn: sqlite3.Connection, table: str) -> List[str]:
        return [r[0] for r in conn.execute("SELECT name FROM pragma_table_info(?)", (table,))]

    def _apply_migrations(self) -> None:
        for table, column, statement in _COLUMN_MIGRATIONS:
            if column in self._table_columns(self.conn, table):
                continue
            self.conn.execute(statement)

    def _init_schema(self) -> None:
        with self._lock:
            self.conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS users (
                    id             INTEGER PRIMARY KEY AUTOINCREMENT,
                    username       TEXT    NOT NULL UNIQUE,
                    login          TEXT,
                    password_hash  TEXT    NOT NULL,
                    salt           TEXT    NOT NULL DEFAULT '',
                    role           TEXT    NOT NULL DEFAULT 'user',
                    is_active      INTEGER NOT NULL DEFAULT 1,
                    device_id      TEXT,
                    created_at     TEXT,
                    last_login     TEXT,
                    last_seen      TEXT,
                    failed_attempts INTEGER NOT NULL DEFAULT 0,
                    locked_until   TEXT
                );

                CREATE TABLE IF NOT EXISTS baseline (
                    id            INTEGER PRIMARY KEY AUTOINCREMENT,
                    file_path     TEXT    NOT NULL UNIQUE,
                    file_hash     TEXT    NOT NULL,
                    algorithm     TEXT    NOT NULL DEFAULT 'sha256',
                    file_size     INTEGER,
                    added_by      TEXT,
                    added_at      TEXT,
                    last_checked  TEXT,
                    status        TEXT
                );

                CREATE TABLE IF NOT EXISTS security_events (
                    id               INTEGER PRIMARY KEY AUTOINCREMENT,
                    event_datetime   TEXT,
                    source_name      TEXT,
                    user_account     TEXT,
                    source_ip        TEXT,
                    host_ip          TEXT,
                    operation_start  TEXT,
                    operation_end    TEXT,
                    description      TEXT,
                    status           TEXT,
                    action           TEXT,
                    level            TEXT,
                    file_path        TEXT,
                    category         TEXT
                );

                CREATE TABLE IF NOT EXISTS check_runs (
                    id            INTEGER PRIMARY KEY AUTOINCREMENT,
                    started_at    TEXT,
                    ended_at      TEXT,
                    user_account  TEXT,
                    algorithm     TEXT,
                    total         INTEGER,
                    ok_count      INTEGER,
                    fail_count    INTEGER,
                    status        TEXT
                );

                CREATE TABLE IF NOT EXISTS check_results (
                    id         INTEGER PRIMARY KEY AUTOINCREMENT,
                    run_id     INTEGER,
                    file_path  TEXT,
                    status     TEXT,
                    expected   TEXT,
                    actual     TEXT,
                    added_by   TEXT
                );

                CREATE TABLE IF NOT EXISTS update_audit (
                    id            INTEGER PRIMARY KEY AUTOINCREMENT,
                    event_time    TEXT    NOT NULL,
                    ts            TEXT,
                    username      TEXT,
                    user_id       INTEGER,
                    device_id     TEXT,
                    from_version  TEXT,
                    to_version    TEXT,
                    status        TEXT    NOT NULL,
                    ip            TEXT,
                    message       TEXT
                );
                """
            )
            self.conn.commit()

            cols = [r[1] for r in self.conn.execute("PRAGMA table_info(users)")]
            if "salt" not in cols:
                try:
                    self.conn.execute(
                        "ALTER TABLE users ADD COLUMN salt TEXT NOT NULL DEFAULT ''"
                    )
                    self.conn.commit()
                except Exception as exc:
                    _log.debug("пропущено исключение: %s", exc)

            cols = [r[1] for r in self.conn.execute("PRAGMA table_info(users)")]
            if "password_hash" not in cols and "password" in cols:
                try:
                    self.conn.execute(
                        "ALTER TABLE users ADD COLUMN password_hash TEXT NOT NULL DEFAULT ''"
                    )
                    self.conn.execute(
                        "UPDATE users SET password_hash = password "
                        "WHERE password_hash = '' OR password_hash IS NULL"
                    )
                    self.conn.commit()
                except Exception as exc:
                    _log.debug("пропущено исключение: %s", exc)

            # На случай старой БД без update_audit — CREATE IF NOT EXISTS уже выше;
            # дополнительно убеждаемся после миграций users.
            self.conn.execute(
                """
                CREATE TABLE IF NOT EXISTS update_audit (
                    id            INTEGER PRIMARY KEY AUTOINCREMENT,
                    event_time    TEXT    NOT NULL,
                    ts            TEXT,
                    username      TEXT,
                    user_id       INTEGER,
                    device_id     TEXT,
                    from_version  TEXT,
                    to_version    TEXT,
                    status        TEXT    NOT NULL,
                    ip            TEXT,
                    message       TEXT
                )
                """
            )
            self._apply_migrations()
            try:
                self.conn.execute(
                    "UPDATE users SET login = username "
                    "WHERE login IS NULL OR login = ''"
                )
            except Exception as exc:
                _log.debug("пропущено исключение: %s", exc)
            self.conn.commit()

    def _pw_col(self) -> str:
        cols = self._cols or self._user_columns()
        if "password_hash" in cols:
            return "password_hash"
        if "password" in cols:
            return "password"
        return "password_hash"

    def _has_salt(self) -> bool:
        cols = self._cols or self._user_columns()
        return "salt" in cols

    def _ensure_admin(self) -> None:
        with self._lock:
            row = self.conn.execute(
                "SELECT * FROM users WHERE username=?", ("admin",)
            ).fetchone()
        if row is None:
            self._insert_user_row("admin", "admin", "admin")
            return
        data = dict(row)
        if not data.get("password_hash") and not data.get("password"):
            self._update_password_row("admin", "admin")

    def _insert_user_row(self, username: str, password: str, role: str) -> bool:
        pw_buf = _password_to_buf(password)
        try:
            salt = _new_salt() if self._has_salt() else ""
            pw_hash = (
                _pbkdf2_hash(pw_buf, salt)
                if salt
                else hashlib.sha256(bytes(pw_buf)).hexdigest()
            )
            pw_col = self._pw_col()
            cols = self._cols or self._user_columns()

            fields = ["username", pw_col]
            values: List[Any] = [username, pw_hash]

            if "salt" in cols:
                fields.append("salt")
                values.append(salt)
            if "role" in cols:
                fields.append("role")
                values.append(role)
            if "is_active" in cols:
                fields.append("is_active")
                values.append(1)
            if "created_at" in cols:
                fields.append("created_at")
                values.append(now_str())
            if "login" in cols:
                fields.append("login")
                values.append(username)
            if "last_seen" in cols:
                fields.append("last_seen")
                values.append(now_str())

            placeholders = ",".join(["?"] * len(fields))
            sql = f"INSERT INTO users ({', '.join(fields)}) VALUES ({placeholders})"
            try:
                with self._lock:
                    self.conn.execute(sql, values)
                    self.conn.commit()
                self._cols = self._user_columns()
                return True
            except sqlite3.IntegrityError:
                return False
            except Exception:
                try:
                    with self._lock:
                        self.conn.rollback()
                except Exception as exc:
                    _log.debug("пропущено исключение: %s", exc)
                return False
        finally:
            secure_wipe(pw_buf)

    def _update_password_row(self, username: str, password: str) -> bool:
        pw_buf = _password_to_buf(password)
        try:
            salt = _new_salt() if self._has_salt() else ""
            pw_hash = (
                _pbkdf2_hash(pw_buf, salt)
                if salt
                else hashlib.sha256(bytes(pw_buf)).hexdigest()
            )
            pw_col = self._pw_col()
            try:
                with self._lock:
                    if self._has_salt():
                        self.conn.execute(
                            _PW_SET_WITH_SALT[pw_col],
                            (pw_hash, salt, username),
                        )
                    else:
                        self.conn.execute(
                            _PW_SET[pw_col],
                            (pw_hash, username),
                        )
                    self.conn.commit()
                return True
            except Exception:
                return False
        finally:
            secure_wipe(pw_buf)

    def _password_matches(self, data: Dict[str, Any], password: str) -> bool:
        stored = data.get("password_hash") or data.get("password") or ""
        if not stored:
            return False
        salt = data.get("salt") or ""
        pw_buf = _password_to_buf(password)
        try:
            if salt:
                try:
                    if hmac.compare_digest(_pbkdf2_hash(pw_buf, salt), stored):
                        return True
                except Exception as exc:
                    _log.debug("пропущено исключение: %s", exc)
                try:
                    legacy = hashlib.sha256(
                        salt.encode("utf-8") + bytes(pw_buf)
                    ).hexdigest()
                    if hmac.compare_digest(legacy, stored):
                        return True
                except Exception as exc:
                    _log.debug("пропущено исключение: %s", exc)
            try:
                if hmac.compare_digest(
                    hashlib.sha256(bytes(pw_buf)).hexdigest(), stored
                ):
                    return True
            except Exception as exc:
                _log.debug("пропущено исключение: %s", exc)
            return False
        finally:
            secure_wipe(pw_buf)

    # =========================================================================
    # USERS
    # =========================================================================
    def create_user(
        self, username: str, password: str, role: str = "user"
    ) -> bool:
        username = (username or "").strip()
        if not username or not password:
            return False
        if role not in ("user", "admin"):
            role = "user"
        if self.user_exists(username):
            return False
        return self._insert_user_row(username, password, role)

    def register_user(
        self, username: str, password: str, role: str = "user"
    ) -> bool:
        return self.create_user(username, password, role)

    def add_user(
        self, username: str, password: str, role: str = "user"
    ) -> bool:
        return self.create_user(username, password, role)

    def authenticate(
        self, username: str, password: str
    ) -> Optional[Dict[str, Any]]:
        username = (username or "").strip()
        if not username or password is None:
            return None
        with self._lock:
            row = self.conn.execute(
                "SELECT * FROM users WHERE username=?", (username,)
            ).fetchone()
        if row is None:
            return None
        data = dict(row)
        if "is_active" in data and not data.get("is_active", 1):
            return None
        if not self._password_matches(data, password):
            return None

        now = now_str()
        try:
            with self._lock:
                self.conn.execute(
                    "UPDATE users SET last_login=? WHERE username=?",
                    (now, username),
                )
                self.conn.commit()
        except Exception as exc:
            _log.debug("пропущено исключение: %s", exc)
        data["last_login"] = now
        return data

    def verify_user(
        self, username: str, password: str
    ) -> Optional[Dict[str, Any]]:
        return self.authenticate(username, password)

    def login(
        self, username: str, password: str
    ) -> Optional[Dict[str, Any]]:
        return self.authenticate(username, password)

    def get_user(self, username: str) -> Optional[Dict[str, Any]]:
        with self._lock:
            row = self.conn.execute(
                "SELECT id, username, role, is_active, created_at, last_login "
                "FROM users WHERE username=?",
                ((username or "").strip(),),
            ).fetchone()
        return dict(row) if row else None

    def user_exists(self, username: str) -> bool:
        with self._lock:
            row = self.conn.execute(
                "SELECT id FROM users WHERE username=?",
                ((username or "").strip(),),
            ).fetchone()
        return row is not None

    def list_users(self) -> List[Dict[str, Any]]:
        with self._lock:
            rows = self.conn.execute(
                "SELECT id, username, role, is_active, created_at, last_login "
                "FROM users ORDER BY id"
            ).fetchall()
        return [dict(r) for r in rows]

    def set_password(self, username: str, new_password: str) -> bool:
        username = (username or "").strip()
        if not username or not new_password:
            return False
        if not self.user_exists(username):
            return False
        return self._update_password_row(username, new_password)

    def change_password(self, username: str, new_password: str) -> bool:
        return self.set_password(username, new_password)

    def update_password(self, username: str, new_password: str) -> bool:
        return self.set_password(username, new_password)

    def set_role(self, username: str, role: str) -> bool:
        if role not in ("user", "admin"):
            return False
        username = (username or "").strip()
        if username == "admin":
            role = "admin"
        with self._lock:
            cur = self.conn.execute(
                "UPDATE users SET role=? WHERE username=?", (role, username)
            )
            self.conn.commit()
            return cur.rowcount > 0

    def set_active(self, username: str, active: bool) -> bool:
        username = (username or "").strip()
        if username == "admin":
            return False
        with self._lock:
            cur = self.conn.execute(
                "UPDATE users SET is_active=? WHERE username=?",
                (1 if active else 0, username),
            )
            self.conn.commit()
            return cur.rowcount > 0

    def delete_user(self, username: str) -> bool:
        username = (username or "").strip()
        if username == "admin":
            return False
        with self._lock:
            cur = self.conn.execute(
                "DELETE FROM users WHERE username=?", (username,)
            )
            self.conn.commit()
            return cur.rowcount > 0

    def remove_user(self, username: str) -> bool:
        return self.delete_user(username)

    # =========================================================================
    # BASELINE
    # =========================================================================
    def upsert_baseline(
        self,
        file_path: str,
        file_hash: str,
        algorithm: str = "sha256",
        file_size: int = 0,
        added_by: str = "",
    ) -> None:
        now = now_str()
        with self._lock:
            self.conn.execute(
                """
                INSERT INTO baseline
                    (file_path, file_hash, algorithm, file_size, added_by, added_at, status)
                VALUES (?, ?, ?, ?, ?, ?, 'ok')
                ON CONFLICT(file_path) DO UPDATE SET
                    file_hash  = excluded.file_hash,
                    algorithm  = excluded.algorithm,
                    file_size  = excluded.file_size,
                    added_by   = excluded.added_by,
                    added_at   = excluded.added_at,
                    status     = 'ok'
                """,
                (file_path, file_hash, algorithm, file_size, added_by, now),
            )
            self.conn.commit()

    def list_baseline(self) -> List[Dict[str, Any]]:
        with self._lock:
            rows = self.conn.execute(
                "SELECT * FROM baseline ORDER BY id"
            ).fetchall()
        return [dict(r) for r in rows]

    def get_baseline(self, file_path: str) -> Optional[Dict[str, Any]]:
        with self._lock:
            row = self.conn.execute(
                "SELECT * FROM baseline WHERE file_path=?", (file_path,)
            ).fetchone()
        return dict(row) if row else None

    def clear_baseline(self) -> None:
        with self._lock:
            self.conn.execute("DELETE FROM baseline")
            self.conn.commit()

    def delete_baseline(self, file_path: str) -> None:
        with self._lock:
            self.conn.execute(
                "DELETE FROM baseline WHERE file_path=?", (file_path,)
            )
            self.conn.commit()

    def update_baseline_check(
        self,
        file_path: str,
        status: str,
        last_checked: Optional[str] = None,
    ) -> None:
        with self._lock:
            self.conn.execute(
                "UPDATE baseline SET status=?, last_checked=? WHERE file_path=?",
                (status, last_checked or now_str(), file_path),
            )
            self.conn.commit()

    # =========================================================================
    # SECURITY EVENTS
    # =========================================================================
    def add_event(
        self,
        *,
        source_name: str = "integrity_app",
        user_account: str = "",
        source_ip: str = "",
        host_ip: str = "",
        operation_start: str = "",
        operation_end: str = "",
        description: str = "",
        status: str = "info",
        action: str = "",
        level: str = "info",
        file_path: str = "",
        category: str = "general",
        event_datetime: str = "",
    ) -> None:
        with self._lock:
            self.conn.execute(
                """
                INSERT INTO security_events (
                    event_datetime, source_name, user_account, source_ip, host_ip,
                    operation_start, operation_end, description,
                    status, action, level, file_path, category
                ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)
                """,
                (
                    event_datetime or now_str(),
                    source_name,
                    user_account,
                    source_ip or "",
                    host_ip or get_host_ip(),
                    operation_start or now_str(),
                    operation_end or now_str(),
                    description,
                    status,
                    action,
                    level,
                    file_path,
                    category,
                ),
            )
            self.conn.commit()

    def list_events(self, limit: int = 500) -> List[Dict[str, Any]]:
        with self._lock:
            rows = self.conn.execute(
                "SELECT * FROM security_events ORDER BY id DESC LIMIT ?",
                (limit,),
            ).fetchall()
        return [dict(r) for r in rows]

    # =========================================================================
    # CHECK RUNS
    # =========================================================================
    def check_run_start(
        self, user_account: str = "", algorithm: str = "sha256"
    ) -> int:
        with self._lock:
            cur = self.conn.execute(
                "INSERT INTO check_runs "
                "(started_at, user_account, algorithm, total, ok_count, fail_count, status) "
                "VALUES (?, ?, ?, 0, 0, 0, 'running')",
                (now_str(), user_account, algorithm),
            )
            self.conn.commit()
            return int(cur.lastrowid)

    def start_check_run(
        self, user_account: str = "", algorithm: str = "sha256"
    ) -> int:
        return self.check_run_start(user_account, algorithm)

    def check_run_finish(
        self,
        run_id: int,
        summary: Optional[Dict[str, Any]] = None,
        status: str = "success",
    ) -> None:
        summary = summary or {}
        total = int(summary.get("total", 0) or 0)
        ok_count = int(summary.get("ok", 0) or 0)
        fail_count = int(
            (summary.get("modified", 0) or 0)
            + (summary.get("missing", 0) or 0)
            + (summary.get("error", 0) or 0)
        )
        with self._lock:
            self.conn.execute(
                "UPDATE check_runs SET ended_at=?, total=?, ok_count=?, "
                "fail_count=?, status=? WHERE id=?",
                (now_str(), total, ok_count, fail_count, status, run_id),
            )
            self.conn.commit()

    def finish_check_run(
        self,
        run_id: int,
        total: int = 0,
        ok_count: int = 0,
        fail_count: int = 0,
        status: str = "success",
    ) -> None:
        with self._lock:
            self.conn.execute(
                "UPDATE check_runs SET ended_at=?, total=?, ok_count=?, "
                "fail_count=?, status=? WHERE id=?",
                (now_str(), total, ok_count, fail_count, status, run_id),
            )
            self.conn.commit()

    def check_results_add_many(
        self, run_id: int, results: List[Dict[str, Any]]
    ) -> None:
        with self._lock:
            for r in results or []:
                self.conn.execute(
                    "INSERT INTO check_results "
                    "(run_id, file_path, status, expected, actual, added_by) "
                    "VALUES (?,?,?,?,?,?)",
                    (
                        run_id,
                        r.get("path") or r.get("file_path") or "",
                        r.get("status") or "",
                        r.get("expected_hash") or r.get("expected") or "",
                        r.get("current_hash") or r.get("actual") or "",
                        r.get("added_by") or "",
                    ),
                )
            self.conn.commit()

    def add_check_result(
        self,
        run_id: int,
        file_path: str,
        status: str,
        expected: str = "",
        actual: str = "",
        added_by: str = "",
    ) -> None:
        with self._lock:
            self.conn.execute(
                "INSERT INTO check_results "
                "(run_id, file_path, status, expected, actual, added_by) "
                "VALUES (?,?,?,?,?,?)",
                (run_id, file_path, status, expected, actual, added_by),
            )
            self.conn.commit()

    # =========================================================================
    # UPDATE AUDIT (безопасное обновление ПО, вариант Б)
    # status: downloaded | verified | installed | failed | rolled_back | sbom_mismatch
    # =========================================================================
    def add_update_audit(
        self,
        *,
        username: str = "",
        device_id: str = "",
        from_version: str = "",
        to_version: str = "",
        status: str = "",
        ip: str = "",
        message: str = "",
        event_time: str = "",
        user_id: Optional[int] = None,
    ) -> int:
        """Пишет запись аудита обновления. Возвращает id строки."""
        ts = event_time or now_str()
        with self._lock:
            uid = user_id
            if uid is None and username:
                try:
                    row = self.conn.execute(
                        "SELECT id FROM users WHERE username = ? OR login = ?",
                        (username, username),
                    ).fetchone()
                except Exception:
                    row = self.conn.execute(
                        "SELECT id FROM users WHERE username = ?",
                        (username,),
                    ).fetchone()
                if row is not None:
                    uid = int(row[0])
            cur = self.conn.execute(
                """
                INSERT INTO update_audit (
                    event_time, ts, username, user_id, device_id,
                    from_version, to_version, status, ip, message
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    ts,
                    ts,
                    username or "",
                    uid,
                    device_id or "",
                    from_version or "",
                    to_version or "",
                    status or "failed",
                    ip or get_host_ip(),
                    message or "",
                ),
            )
            self.conn.commit()
            return int(cur.lastrowid)

    def list_update_audit(self, limit: int = 200) -> List[Dict[str, Any]]:
        """Список записей аудита обновлений (новые сверху)."""
        with self._lock:
            rows = self.conn.execute(
                "SELECT * FROM update_audit ORDER BY id DESC LIMIT ?",
                (int(limit),),
            ).fetchall()
        return [dict(r) for r in rows]

    def close(self) -> None:
        try:
            with self._lock:
                self.conn.close()
        except Exception as exc:
            _log.debug("пропущено исключение: %s", exc)