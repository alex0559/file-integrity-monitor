"""Негативные функциональные тесты: пустые, чужие и недопустимые данные."""

from __future__ import annotations

import pytest

from core.auth_service import AuthError
from core.log_analyzer import COLOR_AUTH_FAIL, LogAnalyzer
from core.updater.file_source import FileSource
from core.updater.models import Manifest
from integrity_core import FileIntegrityChecker

from tests.conftest import DEVICE, PASSWORD


@pytest.mark.parametrize(
    "login, password, code",
    [
        ("", PASSWORD, "bad_login"),
        ("student", "", "bad_password"),
        ("student", None, "bad_password"),
        (None, PASSWORD, "bad_login"),
    ],
)
def test_register_rejects_empty_values(auth, login, password, code):
    with pytest.raises(AuthError) as exc:
        auth.register(login, password, device_id=DEVICE)
    assert exc.value.code == code


def test_login_unknown_user(auth):
    with pytest.raises(AuthError) as exc:
        auth.login("ghost", PASSWORD, device_id=DEVICE)
    assert exc.value.code == "bad_credentials"


def test_login_wrong_password(auth):
    auth.register("student", PASSWORD, device_id=DEVICE)
    with pytest.raises(AuthError) as exc:
        auth.login("student", "wrong-pass", device_id=DEVICE)
    assert exc.value.code == "bad_credentials"


def test_login_empty_credentials(auth):
    with pytest.raises(AuthError) as exc:
        auth.login("", "", device_id=DEVICE)
    assert exc.value.code == "bad_credentials"


def test_register_duplicate_login(auth):
    auth.register("student", PASSWORD, device_id=DEVICE)
    with pytest.raises(AuthError) as exc:
        auth.register("student", PASSWORD, device_id=DEVICE)
    assert exc.value.code == "exists"


def test_login_disabled_account(auth, db):
    auth.register("student", PASSWORD, device_id=DEVICE)
    db.conn.execute(
        "UPDATE users SET is_active=0 WHERE username=?", ("student",)
    )
    db.conn.commit()
    with pytest.raises(AuthError) as exc:
        auth.login("student", PASSWORD, device_id=DEVICE)
    assert exc.value.code == "disabled"


def test_login_from_unknown_device(auth):
    auth.register("student", PASSWORD, device_id="device-a")
    with pytest.raises(AuthError) as exc:
        auth.login("student", PASSWORD, device_id="device-b")
    assert exc.value.code == "device_mismatch"


def test_recovery_rejects_wrong_code(auth):
    auth.register("student", PASSWORD, device_id=DEVICE)
    with pytest.raises(AuthError) as exc:
        auth.recover_device("student", "0000-0000-0000", device_id="other-device")
    assert exc.value.code == "bad_recovery"


def test_foreign_role_is_not_granted(auth):
    created = auth.register("student", PASSWORD, device_id=DEVICE, role="root")
    assert created["role"] == "user"


def test_me_without_token(auth):
    with pytest.raises(AuthError) as exc:
        auth.me(None)
    assert exc.value.code == "no_token"


def test_me_unknown_token(auth):
    with pytest.raises(AuthError) as exc:
        auth.me("not-a-real-token")
    assert exc.value.code == "invalid_token"


def test_logout_without_token(auth):
    assert auth.logout(None) is False
    assert auth.logout("") is False


def test_hash_missing_file(tmp_path):
    checker = FileIntegrityChecker(baseline_path=str(tmp_path / "baseline.json"))
    with pytest.raises(FileNotFoundError):
        checker.hash_file(tmp_path / "missing.bin")


def test_unsupported_hash_algorithm(tmp_path):
    with pytest.raises(ValueError):
        FileIntegrityChecker(
            algorithm="md4", baseline_path=str(tmp_path / "baseline.json")
        )


def test_modified_file_and_deleted_file(tmp_path):
    target = tmp_path / "doc.txt"
    target.write_text("one", encoding="utf-8")
    checker = FileIntegrityChecker(baseline_path=str(tmp_path / "baseline.json"))
    checker.add_target(target)
    target.write_text("two", encoding="utf-8")
    assert checker.check_file(target)["status"] == "modified"
    target.unlink()
    assert checker.check_file(target)["status"] == "missing"


def test_file_outside_baseline(tmp_path):
    target = tmp_path / "extra.txt"
    target.write_text("x", encoding="utf-8")
    checker = FileIntegrityChecker(baseline_path=str(tmp_path / "baseline.json"))
    assert checker.check_file(target)["status"] == "not_in_baseline"


def test_manifest_path_missing(tmp_path):
    with pytest.raises(FileNotFoundError):
        FileSource(tmp_path / "manifest.json")


def test_manifest_json_not_object(tmp_path):
    path = tmp_path / "manifest.json"
    path.write_text("[]", encoding="utf-8")
    with pytest.raises(ValueError):
        FileSource(path).load_manifest()


@pytest.mark.parametrize("size", [{"n": 1}, [1], b"12", "12abc"])
def test_manifest_rejects_bad_package_size(size):
    with pytest.raises(ValueError):
        Manifest.from_dict({"version": "1.2.0", "package_size": size})


def test_manifest_without_version(tmp_path):
    path = tmp_path / "manifest.json"
    path.write_text('{"package_size": 1}', encoding="utf-8")
    with pytest.raises(ValueError):
        FileSource(path).load_manifest()


def test_log_analyzer_marks_failed_auth(db):
    analyzer = LogAnalyzer(db)
    color = analyzer._color(
        "auth", "login", "warning", "failure", "неуспешный вход"
    )
    assert color == COLOR_AUTH_FAIL
