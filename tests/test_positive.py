"""Позитивные функциональные тесты: верные данные дают ожидаемый результат."""

from __future__ import annotations

from core.auth_service import password_strength
from core.config_manager import ConfigManager
from core.log_analyzer import COLOR_AUTH_OK, LogAnalyzer
from core.updater.models import Manifest
from core.updater.updater import version_greater, version_less
from integrity_core import FileIntegrityChecker

from tests.conftest import DEVICE, PASSWORD

SHA256_ABC = (
    "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
)


def test_register_and_login_success(auth):
    created = auth.register("student", PASSWORD, device_id=DEVICE)
    assert created["username"] == "student"
    assert created["role"] == "user"
    assert created["recovery_code"]

    session = auth.login("student", PASSWORD, device_id=DEVICE)
    assert session["token"]
    assert session["token_type"] == "Bearer"
    assert session["user"]["username"] == "student"
    assert session["user"]["role"] == "user"
    assert session["expires_at"]


def test_default_admin_login(auth):
    session = auth.login("admin", "admin", device_id=DEVICE)
    assert session["user"]["username"] == "admin"
    assert session["user"]["role"] == "admin"
    assert session["token"]


def test_me_returns_current_profile(auth):
    auth.register("student", PASSWORD, device_id=DEVICE)
    session = auth.login("student", PASSWORD, device_id=DEVICE)
    profile = auth.me(session["token"])
    assert profile["username"] == "student"
    assert profile["role"] == "user"
    assert profile["expires_at"] == session["expires_at"]


def test_logout_ends_session(auth):
    auth.register("student", PASSWORD, device_id=DEVICE)
    session = auth.login("student", PASSWORD, device_id=DEVICE)
    assert auth.logout(session["token"]) is True
    from core.auth_service import AuthError

    try:
        auth.me(session["token"])
    except AuthError as exc:
        assert exc.code == "invalid_token"
    else:
        raise AssertionError("сессия должна быть закрыта")


def test_hash_file_sha256_known_vector(tmp_path):
    target = tmp_path / "sample.txt"
    target.write_bytes(b"abc")
    checker = FileIntegrityChecker(baseline_path=str(tmp_path / "baseline.json"))
    assert checker.hash_file(target) == SHA256_ABC


def test_unchanged_file_status_ok(tmp_path):
    target = tmp_path / "doc.txt"
    target.write_text("hello", encoding="utf-8")
    checker = FileIntegrityChecker(baseline_path=str(tmp_path / "baseline.json"))
    assert checker.add_target(target) == 1
    result = checker.check_file(target)
    assert result["status"] == "ok"
    assert result["current_hash"] == result["expected_hash"]


def test_manifest_from_valid_dict():
    manifest = Manifest.from_dict(
        {
            "version": "1.2.0",
            "min_supported": "1.0.0",
            "release_date": "2026-10-24",
            "package_path": "package.zip",
            "package_size": 128,
            "package_sha256": "AB" * 32,
            "signature": "c2ln",
            "sbom": {"format": "CycloneDX", "path": "sbom.json", "sha256": "FF"},
            "critical": False,
        }
    )
    assert manifest.version == "1.2.0"
    assert manifest.min_supported == "1.0.0"
    assert manifest.package_size == 128
    assert manifest.package_sha256 == "ab" * 32
    assert manifest.sbom.format == "CycloneDX"
    assert manifest.sbom.sha256 == "ff"


def test_config_size_and_period():
    assert ConfigManager.parse_size("100MB") == 100 * 1024 ** 2
    assert ConfigManager.parse_period_days("30d") == 30


def test_version_order():
    assert version_less("1.1.0", "1.2.0") is True
    assert version_greater("1.2.0", "1.1.0") is True
    assert version_less("1.2.0", "1.2.0") is False


def test_password_strength_excellent():
    score, label = password_strength(PASSWORD)
    assert score == 5
    assert label == "отличный"


def test_log_analyzer_marks_successful_auth(db):
    analyzer = LogAnalyzer(db)
    color = analyzer._color("auth", "login", "info", "success", "успешный вход")
    assert color == COLOR_AUTH_OK
