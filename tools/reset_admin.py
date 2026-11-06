# -*- coding: utf-8 -*-
import hashlib
import sqlite3
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

DB = ROOT / "data" / "integrity.db"
print("ROOT =", ROOT)
print("DB   =", DB)
print("exists =", DB.exists())

DB.parent.mkdir(parents=True, exist_ok=True)

def h(p: str) -> str:
    return hashlib.sha256(p.encode("utf-8")).hexdigest()

conn = sqlite3.connect(str(DB))
conn.row_factory = sqlite3.Row

conn.execute(
    """
    CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT NOT NULL UNIQUE,
        password_hash TEXT NOT NULL,
        role TEXT NOT NULL DEFAULT 'user',
        is_active INTEGER NOT NULL DEFAULT 1,
        created_at TEXT,
        last_login TEXT
    )
    """
)
conn.commit()

# показать колонки
cols = [r[1] for r in conn.execute("PRAGMA table_info(users)")]
print("cols =", cols)

# удалить всех и создать admin + testuser
conn.execute("DELETE FROM users")
conn.execute(
    "INSERT INTO users (username, password_hash, role, is_active, created_at) VALUES (?,?,?,?,?)",
    ("admin", h("admin"), "admin", 1, "2026-01-01 00:00:00"),
)
conn.execute(
    "INSERT INTO users (username, password_hash, role, is_active, created_at) VALUES (?,?,?,?,?)",
    ("aleksey", h("1234"), "user", 1, "2026-01-01 00:00:00"),
)
conn.commit()

print("users in DB:")
for r in conn.execute("SELECT username, role, password_hash, is_active FROM users"):
    print(" ", dict(r))

conn.close()

# проверка через Database как в программе
from core.database import Database
db = Database(str(DB))
print("Database.path =", db.path)
for u, p in [("admin", "admin"), ("aleksey", "1234")]:
    r = db.verify_user(u, p)
    print(f"verify_user({u!r}, {p!r}) ->", "OK" if r else "FAIL", r)
print("DONE")