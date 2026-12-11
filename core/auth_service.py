# -*- coding: utf-8 -*-
"""
AuthService — register / login / logout / me
PBKDF2-HMAC-SHA256 (200_000), salt, device_id, sessions, rate-limit,
одноразовый recovery-код, audit login_audit.
"""

from __future__ import annotations

import hashlib
import hmac
import logging
import secrets
from datetime import datetime, timedelta
from typing import Any, Dict, List, Optional, Tuple, Union

try:
    from .device_fingerprint import get_device_id
except Exception:
    try:
        from core.device_fingerprint import get_device_id
    except Exception:
        def get_device_id() -> str:  # type: ignore
            return "unknown-device"

PBKDF2_ITERATIONS = 200_000
TOKEN_TTL_MINUTES = 30
MAX_FAILED_ATTEMPTS = 5
LOCK_MINUTES = 5

_log = logging.getLogger(__name__)

# Колонки users, добавляемые миграцией: статические DDL-операторы без подстановки данных
_USER_COLUMN_DDL = (
    ("login", "ALTER TABLE users ADD COLUMN login TEXT"),
    ("device_id", "ALTER TABLE users ADD COLUMN device_id TEXT"),
    ("last_seen", "ALTER TABLE users ADD COLUMN last_seen TEXT"),
    ("salt", "ALTER TABLE users ADD COLUMN salt TEXT NOT NULL DEFAULT ''"),
    ("recovery_code_hash", "ALTER TABLE users ADD COLUMN recovery_code_hash TEXT"),
    (
        "failed_attempts",
        "ALTER TABLE users ADD COLUMN failed_attempts INTEGER NOT NULL DEFAULT 0",
    ),
    ("locked_until", "ALTER TABLE users ADD COLUMN locked_until TEXT"),
)


def _now() -> str:
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def _now_dt() -> datetime:
    return datetime.now()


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


def password_to_buf(password: Union[str, bytes, bytearray, None]) -> bytearray:
    if password is None:
        return bytearray()
    if isinstance(password, bytearray):
        return password
    if isinstance(password, bytes):
        return bytearray(password)
    return bytearray(str(password).encode("utf-8"))


def hash_password_pbkdf2(
    password: Union[str, bytes, bytearray],
    salt: str,
    *,
    wipe: bool = False,
) -> str:
    own = False
    if isinstance(password, bytearray):
        buf = password
    elif isinstance(password, bytes):
        buf = bytearray(password)
        own = True
    else:
        buf = bytearray(str(password).encode("utf-8"))
        own = True
    try:
        dk = hashlib.pbkdf2_hmac(
            "sha256",
            bytes(buf),
            salt.encode("utf-8"),
            PBKDF2_ITERATIONS,
            dklen=32,
        )
        return dk.hex()
    finally:
        if wipe or own:
            secure_wipe(buf)


def new_salt() -> str:
    return secrets.token_hex(16)


def new_token() -> str:
    return secrets.token_urlsafe(32)


def new_recovery_code() -> str:
    """Человекочитаемый одноразовый код: XXXX-XXXX-XXXX."""
    raw = secrets.token_hex(6).upper()  # 12 hex
    return f"{raw[0:4]}-{raw[4:8]}-{raw[8:12]}"


def hash_recovery_code(code: str) -> str:
    normalized = (code or "").strip().upper().replace(" ", "")
    return hashlib.sha256(normalized.encode("utf-8")).hexdigest()


def password_strength(
    password: Union[str, bytearray, bytes, None]
) -> Tuple[int, str]:
    if isinstance(password, (bytearray, bytes)):
        try:
            pw = bytes(password).decode("utf-8", errors="ignore")
        except Exception:
            pw = ""
    else:
        pw = password or ""
    score = 0
    if len(pw) >= 4:
        score += 1
    if len(pw) >= 8:
        score += 1
    if any(c.isdigit() for c in pw):
        score += 1
    if any(c.isupper() for c in pw) and any(c.islower() for c in pw):
        score += 1
    if any(c in "!@#$%^&*()-_=+[]{};:,.?/" for c in pw):
        score += 1
    labels = {
        0: "очень слабый",
        1: "слабый",
        2: "средний",
        3: "хороший",
        4: "сильный",
        5: "отличный",
    }
    score = min(score, 5)
    return score, labels.get(score, "—")


class AuthError(Exception):
    def __init__(self, message: str, code: str = "error") -> None:
        super().__init__(message)
        self.code = code
        self.message = message


class AuthService:
    def __init__(self, db, sec_logger=None) -> None:
        self.db = db
        self.sec_logger = sec_logger
        self._ensure_schema()
        self._fails: Dict[str, list] = {}

    def _lock(self):
        return getattr(self.db, "_lock", None)

    def _run(self, fn):
        lock = self._lock()
        if lock is not None:
            with lock:
                return fn()
        return fn()

    def _ensure_schema(self) -> None:
        def _run() -> None:
            conn = self.db.conn
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS users (
                    id            INTEGER PRIMARY KEY AUTOINCREMENT,
                    username      TEXT    UNIQUE NOT NULL,
                    login         TEXT,
                    password_hash TEXT    NOT NULL,
                    salt          TEXT    NOT NULL DEFAULT '',
                    role          TEXT    NOT NULL DEFAULT 'user',
                    is_active     INTEGER NOT NULL DEFAULT 1,
                    device_id     TEXT,
                    recovery_code_hash TEXT,
                    created_at    TEXT,
                    last_login    TEXT,
                    last_seen     TEXT,
                    failed_attempts INTEGER NOT NULL DEFAULT 0,
                    locked_until  TEXT
                );

                CREATE TABLE IF NOT EXISTS sessions (
                    token       TEXT PRIMARY KEY,
                    user_id     INTEGER NOT NULL,
                    device_id   TEXT,
                    created_at  TEXT NOT NULL,
                    expires_at  TEXT NOT NULL,
                    FOREIGN KEY(user_id) REFERENCES users(id)
                );

                CREATE TABLE IF NOT EXISTS login_audit (
                    id         INTEGER PRIMARY KEY AUTOINCREMENT,
                    event_time TEXT,
                    username   TEXT,
                    ip         TEXT,
                    device_id  TEXT,
                    result     TEXT,
                    message    TEXT
                );
                """
            )
            cols = [r[1] for r in conn.execute("PRAGMA table_info(users)")]
            for col, statement in _USER_COLUMN_DDL:
                if col not in cols:
                    try:
                        conn.execute(statement)
                    except Exception as exc:
                        _log.debug("миграция users.%s не применена: %s", col, exc)
            try:
                conn.execute(
                    "UPDATE users SET login = username "
                    "WHERE login IS NULL OR login = ''"
                )
            except Exception as exc:
                _log.debug("пропущено исключение: %s", exc)
            conn.commit()

        self._run(_run)

    def _audit(
        self,
        username: str,
        device_id: str,
        result: str,
        message: str,
        ip: str = "127.0.0.1",
    ) -> None:
        try:
            def _ins() -> None:
                self.db.conn.execute(
                    "INSERT INTO login_audit "
                    "(event_time, username, ip, device_id, result, message) "
                    "VALUES (?,?,?,?,?,?)",
                    (_now(), username, ip, device_id or "", result, message),
                )
                self.db.conn.commit()

            self._run(_ins)
        except Exception as exc:
            _log.debug("пропущено исключение: %s", exc)
        if self.sec_logger:
            try:
                ok = result == "success"
                self.sec_logger.log_auth(
                    ok,
                    f"{message} | ip={ip} | device={(device_id or '')[:16]}",
                    user=username,
                )
            except Exception as exc:
                _log.debug("пропущено исключение: %s", exc)

    def _read_lock(self, username: str) -> Optional[Dict[str, Any]]:
        def _q() -> Optional[Dict[str, Any]]:
            try:
                row = self.db.conn.execute(
                    "SELECT failed_attempts, locked_until FROM users "
                    "WHERE username = ? OR login = ?",
                    (username, username),
                ).fetchone()
            except Exception:
                return None
            return dict(row) if row else None

        try:
            return self._run(_q)
        except Exception:
            return None

    def _check_lock(self, username: str) -> None:
        until = None
        rec = self._fails.get(username.lower())
        if rec and rec[1] and _now_dt() < rec[1]:
            until = rec[1]
        data = self._read_lock(username) or {}
        raw_until = data.get("locked_until")
        if raw_until:
            try:
                db_until = datetime.strptime(str(raw_until), "%Y-%m-%d %H:%M:%S")
                if until is None or db_until > until:
                    until = db_until
            except Exception as exc:
                _log.debug("пропущено исключение: %s", exc)
        if until and _now_dt() < until:
            left = int((until - _now_dt()).total_seconds() // 60) + 1
            raise AuthError(
                f"Слишком много попыток. Повторите через ~{left} мин.",
                code="locked",
            )

    def _register_fail(self, username: str) -> None:
        key = username.lower()
        data = self._read_lock(username) or {}
        fails = int(data.get("failed_attempts") or 0) + 1
        lock_until = None
        if fails >= MAX_FAILED_ATTEMPTS:
            lock_until = _now_dt() + timedelta(minutes=LOCK_MINUTES)
            fails = 0
        self._fails[key] = [fails, lock_until]
        stamp = (
            lock_until.strftime("%Y-%m-%d %H:%M:%S") if lock_until else None
        )

        def _upd() -> None:
            try:
                self.db.conn.execute(
                    "UPDATE users SET failed_attempts=?, locked_until=? "
                    "WHERE username=? OR login=?",
                    (fails, stamp, username, username),
                )
                self.db.conn.commit()
            except Exception as exc:
                _log.debug("пропущено исключение: %s", exc)

        try:
            self._run(_upd)
        except Exception as exc:
            _log.debug("пропущено исключение: %s", exc)

    def _register_ok(self, username: str) -> None:
        self._fails.pop(username.lower(), None)

        def _upd() -> None:
            try:
                self.db.conn.execute(
                    "UPDATE users SET failed_attempts=0, locked_until=NULL "
                    "WHERE username=? OR login=?",
                    (username, username),
                )
                self.db.conn.commit()
            except Exception as exc:
                _log.debug("пропущено исключение: %s", exc)

        try:
            self._run(_upd)
        except Exception as exc:
            _log.debug("пропущено исключение: %s", exc)

    def _verify_password(
        self, pw_buf: bytearray, stored_hash: str, salt: str
    ) -> bool:
        if not stored_hash:
            return False
        if salt:
            try:
                cand = hashlib.pbkdf2_hmac(
                    "sha256",
                    bytes(pw_buf),
                    salt.encode("utf-8"),
                    PBKDF2_ITERATIONS,
                    dklen=32,
                ).hex()
                if hmac.compare_digest(cand, stored_hash):
                    return True
            except Exception as exc:
                _log.debug("пропущено исключение: %s", exc)
            try:
                legacy = hashlib.sha256(
                    salt.encode("utf-8") + bytes(pw_buf)
                ).hexdigest()
                if hmac.compare_digest(legacy, stored_hash):
                    return True
            except Exception as exc:
                _log.debug("пропущено исключение: %s", exc)
        try:
            legacy2 = hashlib.sha256(bytes(pw_buf)).hexdigest()
            if hmac.compare_digest(legacy2, stored_hash):
                return True
        except Exception as exc:
            _log.debug("пропущено исключение: %s", exc)
        return False

    def _upgrade_hash_if_needed(
        self, user_id: int, pw_buf: bytearray, stored_hash: str, salt: str
    ) -> None:
        if salt:
            try:
                good = hashlib.pbkdf2_hmac(
                    "sha256",
                    bytes(pw_buf),
                    salt.encode("utf-8"),
                    PBKDF2_ITERATIONS,
                    dklen=32,
                ).hex()
                if hmac.compare_digest(good, stored_hash):
                    return
            except Exception as exc:
                _log.debug("пропущено исключение: %s", exc)
        new_s = new_salt()
        try:
            new_h = hashlib.pbkdf2_hmac(
                "sha256",
                bytes(pw_buf),
                new_s.encode("utf-8"),
                PBKDF2_ITERATIONS,
                dklen=32,
            ).hex()
        except Exception:
            return

        def _upd() -> None:
            self.db.conn.execute(
                "UPDATE users SET password_hash=?, salt=? WHERE id=?",
                (new_h, new_s, user_id),
            )
            self.db.conn.commit()

        try:
            self._run(_upd)
        except Exception as exc:
            _log.debug("пропущено исключение: %s", exc)

    # ------------------------------------------------------------------ API
    def register(
        self,
        login: str,
        password: Union[str, bytearray],
        device_id: Optional[str] = None,
        role: str = "user",
    ) -> Dict[str, Any]:
        """
        Регистрация. В ответе recovery_code — ПОКАЗАТЬ ОДИН РАЗ.
        В БД только recovery_code_hash.
        """
        login = (login or "").strip()
        pw_buf = password_to_buf(password)
        try:
            if len(login) < 3:
                raise AuthError("Логин не короче 3 символов", "bad_login")
            if len(pw_buf) < 4:
                raise AuthError("Пароль не короче 4 символов", "bad_password")
            if role not in ("user", "admin"):
                role = "user"

            def _exists() -> Any:
                return self.db.conn.execute(
                    "SELECT id FROM users WHERE username=?", (login,)
                ).fetchone()

            if self._run(_exists):
                raise AuthError("Такой логин уже занят", "exists")

            device_id = device_id or get_device_id()
            salt = new_salt()
            pw_hash = hashlib.pbkdf2_hmac(
                "sha256",
                bytes(pw_buf),
                salt.encode("utf-8"),
                PBKDF2_ITERATIONS,
                dklen=32,
            ).hex()

            recovery_plain = new_recovery_code()
            recovery_hash = hash_recovery_code(recovery_plain)
            now = _now()

            def _insert() -> int:
                cur = self.db.conn.execute(
                    "INSERT INTO users (username, login, password_hash, salt, role, "
                    "is_active, device_id, recovery_code_hash, created_at, "
                    "last_seen) VALUES (?,?,?,?,?,1,?,?,?,?)",
                    (
                        login,
                        login,
                        pw_hash,
                        salt,
                        role,
                        device_id,
                        recovery_hash,
                        now,
                        now,
                    ),
                )
                self.db.conn.commit()
                return int(cur.lastrowid)

            user_id = self._run(_insert)
            self._audit(login, device_id, "success", "registration")
            if self.sec_logger:
                try:
                    self.sec_logger.log_user_manage(
                        "add", login, f"self-registration role={role}"
                    )
                except Exception as exc:
                    _log.debug("пропущено исключение: %s", exc)
            return {
                "id": user_id,
                "username": login,
                "role": role,
                "device_id": device_id,
                "created_at": now,
                # plaintext только здесь, в БД его нет
                "recovery_code": recovery_plain,
            }
        finally:
            secure_wipe(pw_buf)

    def login(
        self,
        login: str,
        password: Union[str, bytearray],
        device_id: Optional[str] = None,
    ) -> Dict[str, Any]:
        login = (login or "").strip()
        device_id = device_id or get_device_id()
        pw_buf = password_to_buf(password)
        try:
            self._check_lock(login)

            def _fetch() -> Any:
                return self.db.conn.execute(
                    "SELECT * FROM users WHERE username=?", (login,)
                ).fetchone()

            row = self._run(_fetch)
            if row is None:
                self._register_fail(login)
                self._audit(login, device_id, "fail", "unknown user")
                raise AuthError(
                    "Неверный логин или пароль", "bad_credentials"
                )

            data = dict(row)
            if not data.get("is_active", 1):
                self._audit(login, device_id, "fail", "user disabled")
                raise AuthError("Учётная запись отключена", "disabled")

            if not self._verify_password(
                pw_buf,
                data.get("password_hash") or "",
                data.get("salt") or "",
            ):
                self._register_fail(login)
                self._audit(login, device_id, "fail", "bad password")
                raise AuthError(
                    "Неверный логин или пароль", "bad_credentials"
                )

            stored_dev = data.get("device_id") or None
            if not stored_dev:
                def _bind() -> None:
                    self.db.conn.execute(
                        "UPDATE users SET device_id=? WHERE id=?",
                        (device_id, data["id"]),
                    )
                    self.db.conn.commit()

                self._run(_bind)
                stored_dev = device_id
            elif stored_dev != device_id:
                self._audit(login, device_id, "fail", "device mismatch")
                raise AuthError(
                    "Вход с незнакомого устройства. "
                    "Введите одноразовый recovery-код (выдан при регистрации) "
                    "или обратитесь к администратору.",
                    code="device_mismatch",
                )

            self._upgrade_hash_if_needed(
                data["id"],
                pw_buf,
                data.get("password_hash") or "",
                data.get("salt") or "",
            )
            self._register_ok(login)

            token = new_token()
            created = _now_dt()
            expires = created + timedelta(minutes=TOKEN_TTL_MINUTES)

            def _session() -> None:
                self.db.conn.execute(
                    "INSERT INTO sessions "
                    "(token, user_id, device_id, created_at, expires_at) "
                    "VALUES (?,?,?,?,?)",
                    (
                        token,
                        data["id"],
                        device_id,
                        created.strftime("%Y-%m-%d %H:%M:%S"),
                        expires.strftime("%Y-%m-%d %H:%M:%S"),
                    ),
                )
                self.db.conn.execute(
                    "UPDATE users SET last_login=?, last_seen=?, "
                    "login=CASE WHEN login IS NULL OR login='' "
                    "THEN username ELSE login END WHERE id=?",
                    (_now(), _now(), data["id"]),
                )
                self.db.conn.commit()

            self._run(_session)
            self._audit(login, device_id, "success", "login")
            return {
                "token": token,
                "token_type": "Bearer",
                "expires_at": expires.strftime("%Y-%m-%d %H:%M:%S"),
                "user": {
                    "id": data["id"],
                    "username": data["username"],
                    "role": data.get("role") or "user",
                    "device_id": stored_dev,
                },
            }
        finally:
            secure_wipe(pw_buf)

    def recover_device(
        self,
        login: str,
        recovery_code: str,
        device_id: Optional[str] = None,
    ) -> Dict[str, Any]:
        """
        Сброс привязки устройства одноразовым recovery-кодом.
        Код сгорает после успешного использования.
        """
        login = (login or "").strip()
        device_id = device_id or get_device_id()
        code = (recovery_code or "").strip()
        if not login or not code:
            raise AuthError("Укажите логин и recovery-код", "bad_request")

        def _fetch() -> Any:
            return self.db.conn.execute(
                "SELECT * FROM users WHERE username=?", (login,)
            ).fetchone()

        row = self._run(_fetch)
        if row is None:
            self._audit(login, device_id, "fail", "recovery: unknown user")
            raise AuthError(
                "Неверный логин или recovery-код", "bad_recovery"
            )

        data = dict(row)
        stored = data.get("recovery_code_hash") or ""
        if not stored:
            self._audit(login, device_id, "fail", "recovery: no code")
            raise AuthError(
                "Recovery-код не задан. Обратитесь к администратору.",
                "no_recovery",
            )

        if not hmac.compare_digest(hash_recovery_code(code), stored):
            self._register_fail(login)
            self._audit(login, device_id, "fail", "recovery: bad code")
            raise AuthError(
                "Неверный логин или recovery-код", "bad_recovery"
            )

        def _reset() -> None:
            # привязать текущее устройство, сжечь код
            self.db.conn.execute(
                "UPDATE users SET device_id=?, recovery_code_hash=NULL "
                "WHERE id=?",
                (device_id, data["id"]),
            )
            self.db.conn.commit()

        self._run(_reset)
        self._audit(login, device_id, "success", "recovery: device reset")
        if self.sec_logger:
            try:
                self.sec_logger.log_user_manage(
                    "modify", login, "device reset via recovery code"
                )
            except Exception as exc:
                _log.debug("пропущено исключение: %s", exc)
        return {
            "username": login,
            "device_id": device_id,
            "message": "Привязка устройства сброшена. Войдите с паролем.",
        }

    def logout(self, token: Optional[str]) -> bool:
        if not token:
            return False

        def _del() -> int:
            cur = self.db.conn.execute(
                "DELETE FROM sessions WHERE token=?", (token,)
            )
            self.db.conn.commit()
            return cur.rowcount

        return self._run(_del) > 0

    def me(self, token: Optional[str]) -> Dict[str, Any]:
        if not token:
            raise AuthError("Нет токена", "no_token")

        def _fetch() -> Any:
            return self.db.conn.execute(
                "SELECT s.token, s.expires_at, s.device_id AS sess_dev, "
                "u.id, u.username, u.role, u.is_active, u.device_id "
                "FROM sessions s JOIN users u ON u.id = s.user_id "
                "WHERE s.token=?",
                (token,),
            ).fetchone()

        row = self._run(_fetch)
        if row is None:
            raise AuthError("Сессия недействительна", "invalid_token")
        data = dict(row)
        try:
            exp = datetime.strptime(data["expires_at"], "%Y-%m-%d %H:%M:%S")
        except Exception:
            exp = _now_dt() - timedelta(seconds=1)
        if _now_dt() > exp:
            def _expire() -> None:
                self.db.conn.execute(
                    "DELETE FROM sessions WHERE token=?", (token,)
                )
                self.db.conn.commit()

            self._run(_expire)
            raise AuthError(
                "Срок сессии истёк. Войдите снова.", "expired"
            )
        if not data.get("is_active", 1):
            raise AuthError("Учётная запись отключена", "disabled")

        try:
            def _seen() -> None:
                self.db.conn.execute(
                    "UPDATE users SET last_seen=? WHERE id=?",
                    (_now(), data["id"]),
                )
                self.db.conn.commit()

            self._run(_seen)
        except Exception as exc:
            _log.debug("пропущено исключение: %s", exc)

        return {
            "id": data["id"],
            "username": data["username"],
            "role": data.get("role") or "user",
            "device_id": data.get("device_id"),
            "expires_at": data["expires_at"],
        }

    def reset_device_binding(
        self, username: str, admin_user: str = "admin"
    ) -> bool:
        def _reset() -> int:
            cur = self.db.conn.execute(
                "UPDATE users SET device_id=NULL WHERE username=?",
                (username,),
            )
            self.db.conn.commit()
            return cur.rowcount

        rc = self._run(_reset)
        if self.sec_logger:
            try:
                self.sec_logger.log_user_manage(
                    "modify",
                    username,
                    f"device_id reset by {admin_user}",
                )
            except Exception as exc:
                _log.debug("пропущено исключение: %s", exc)
        return rc > 0

    def issue_recovery_code(
        self, username: str, admin_user: str = "admin"
    ) -> str:
        """Admin: выдать новый recovery-код (plaintext вернуть один раз)."""
        plain = new_recovery_code()
        h = hash_recovery_code(plain)

        def _upd() -> int:
            cur = self.db.conn.execute(
                "UPDATE users SET recovery_code_hash=? WHERE username=?",
                (h, (username or "").strip()),
            )
            self.db.conn.commit()
            return cur.rowcount

        rc = self._run(_upd)
        if not rc:
            raise AuthError("Пользователь не найден", "not_found")
        if self.sec_logger:
            try:
                self.sec_logger.log_user_manage(
                    "modify",
                    username,
                    f"new recovery code by {admin_user}",
                )
            except Exception as exc:
                _log.debug("пропущено исключение: %s", exc)
        return plain

    def change_password(
        self,
        username: str,
        new_password: Union[str, bytearray],
        admin_user: str = "admin",
    ) -> bool:
        pw_buf = password_to_buf(new_password)
        try:
            if len(pw_buf) < 4:
                raise AuthError(
                    "Пароль не короче 4 символов", "bad_password"
                )
            salt = new_salt()
            pw_hash = hashlib.pbkdf2_hmac(
                "sha256",
                bytes(pw_buf),
                salt.encode("utf-8"),
                PBKDF2_ITERATIONS,
                dklen=32,
            ).hex()

            def _upd() -> int:
                cur = self.db.conn.execute(
                    "UPDATE users SET password_hash=?, salt=? "
                    "WHERE username=?",
                    (pw_hash, salt, (username or "").strip()),
                )
                self.db.conn.commit()
                return cur.rowcount

            rc = self._run(_upd)
            if rc and self.sec_logger:
                try:
                    self.sec_logger.log_user_manage(
                        "modify",
                        username,
                        f"password change by {admin_user}",
                    )
                except Exception as exc:
                    _log.debug("пропущено исключение: %s", exc)
            return rc > 0
        finally:
            secure_wipe(pw_buf)

    def list_audit(self, limit: int = 200) -> List[Dict[str, Any]]:
        def _q() -> list:
            rows = self.db.conn.execute(
                "SELECT * FROM login_audit ORDER BY id DESC LIMIT ?",
                (limit,),
            ).fetchall()
            return [dict(r) for r in rows]

        return self._run(_q)