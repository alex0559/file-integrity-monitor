"""Контроль краевых значений: длина, размер, версии и границы дат."""

from __future__ import annotations

from datetime import datetime

import pytest

from core.auth_service import AuthError, password_strength
from core.config_manager import ConfigManager
from core.updater.updater import version_less
from integrity_core import DirectoryIntegrityChecker, FileIntegrityChecker

from tests.conftest import DEVICE, PASSWORD

EMPTY_SHA256 = (
    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
)


def _freeze(monkeypatch, moment: datetime) -> None:
    class Frozen(datetime):
        @classmethod
        def now(cls, tz=None):
            return moment

    monkeypatch.setattr("core.auth_service.datetime", Frozen)


def _replace_session(db, token: str, user_id: int, expires_at: str) -> None:
    db.conn.execute("DELETE FROM sessions WHERE token=?", (token,))
    db.conn.execute(
        "INSERT INTO sessions (token, user_id, device_id, created_at, expires_at) "
        "VALUES (?,?,?,?,?)",
        (token, user_id, DEVICE, expires_at, expires_at),
    )
    db.conn.commit()


@pytest.mark.parametrize(
    "login, accepted",
    [
        ("", False),
        ("a", False),
        ("ab", False),
        ("abc", True),
        ("abcd", True),
    ],
)
def test_login_length_boundary(auth, login, accepted):
    if accepted:
        created = auth.register(login, PASSWORD, device_id=DEVICE)
        assert created["username"] == login
        return
    with pytest.raises(AuthError) as exc:
        auth.register(login, PASSWORD, device_id=DEVICE)
    assert exc.value.code == "bad_login"


@pytest.mark.parametrize(
    "password, accepted",
    [
        ("", False),
        ("a", False),
        ("abc", False),
        ("abcd", True),
        ("abcde", True),
    ],
)
def test_password_length_boundary(auth, password, accepted):
    if accepted:
        created = auth.register("usr", password, device_id=DEVICE)
        assert created["username"] == "usr"
        return
    with pytest.raises(AuthError) as exc:
        auth.register("usr", password, device_id=DEVICE)
    assert exc.value.code == "bad_password"


@pytest.mark.parametrize(
    "password, score",
    [
        ("", 0),
        ("a", 0),
        ("abc", 0),
        ("abcd", 1),
        ("abcdefg", 1),
        ("abcdefgh", 2),
    ],
)
def test_password_strength_length_boundary(password, score):
    got, _label = password_strength(password)
    assert got == score


def test_empty_file_one_byte_and_collections(tmp_path):
    checker = FileIntegrityChecker(baseline_path=str(tmp_path / "baseline.json"))
    empty = tmp_path / "empty.bin"
    empty.write_bytes(b"")
    one = tmp_path / "one.bin"
    one.write_bytes(b"a")

    assert checker.hash_file(empty) == EMPTY_SHA256
    assert checker.hash_file(one) != EMPTY_SHA256
    assert checker.add_files([]) == 0
    assert checker.add_files([one]) == 1

    empty_dir = tmp_path / "empty_dir"
    empty_dir.mkdir()
    one_dir = tmp_path / "one_dir"
    one_dir.mkdir()
    (one_dir / "f.txt").write_text("z", encoding="utf-8")
    directories = DirectoryIntegrityChecker(
        baseline_path=str(tmp_path / "dir-baseline.json")
    )
    assert directories.add_target(empty_dir) == 0
    assert directories.add_target(one_dir) == 1


@pytest.mark.parametrize(
    "raw, expected",
    [
        ("0B", 0),
        ("1B", 1),
        ("1023B", 1023),
        ("1KB", 1024),
        ("1024KB", 1024 ** 2),
        ("1MB", 1024 ** 2),
        ("1GB", 1024 ** 3),
    ],
)
def test_parse_size_boundaries(raw, expected):
    assert ConfigManager.parse_size(raw) == expected


@pytest.mark.parametrize("raw", ["", "nope", "100TB"])
def test_parse_size_above_known_units(raw):
    assert ConfigManager.parse_size(raw) == 100 * 1024 * 1024


@pytest.mark.parametrize(
    "raw, expected",
    [
        ("0d", 0),
        ("1d", 1),
        ("30d", 30),
        ("365d", 365),
        ("", 30),
        ("30", 30),
        ("1w", 30),
    ],
)
def test_parse_period_boundaries(raw, expected):
    assert ConfigManager.parse_period_days(raw) == expected


def test_version_numeric_boundaries():
    assert version_less("1.9.0", "1.10.0") is True
    assert version_less("1.10.0", "1.9.0") is False
    assert version_less("1.2.0", "1.2.0") is False
    assert version_less("0.0.0", "0.0.1") is True
    assert version_less("1", "1.0.1") is True


def test_session_datetime_boundaries(auth, db, monkeypatch):
    created = auth.register("student", PASSWORD, device_id=DEVICE)
    session = auth.login("student", PASSWORD, device_id=DEVICE)
    token = session["token"]
    user_id = created["id"]

    cases = [
        (datetime(2024, 2, 29, 23, 59, 59), "2024-02-29 23:59:59", True),
        (datetime(2024, 3, 1, 0, 0, 0), "2024-02-29 23:59:59", False),
        (datetime(2024, 1, 31, 23, 59, 59), "2024-02-01 00:00:00", True),
        (datetime(2024, 2, 1, 0, 0, 0), "2024-01-31 23:59:59", False),
        (datetime(2024, 12, 31, 23, 59, 59), "2025-01-01 00:00:00", True),
        (datetime(2025, 1, 1, 0, 0, 0), "2024-12-31 23:59:59", False),
        (datetime(2023, 3, 1, 0, 0, 0), "2023-02-29 00:00:00", False),
    ]
    for moment, expires_at, valid in cases:
        _replace_session(db, token, user_id, expires_at)
        _freeze(monkeypatch, moment)
        if valid:
            profile = auth.me(token)
            assert profile["username"] == "student"
            continue
        with pytest.raises(AuthError) as exc:
            auth.me(token)
        assert exc.value.code == "expired"
