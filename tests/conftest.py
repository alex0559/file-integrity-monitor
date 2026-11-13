"""Общие фикстуры тестов средства контроля целостности."""

from __future__ import annotations

import pytest

from core.auth_service import AuthService
from core.database import Database

DEVICE = "lab-device-001"
PASSWORD = "Passw0rd!"


@pytest.fixture
def db(tmp_path):
    return Database(tmp_path / "integrity.db")


@pytest.fixture
def auth(db):
    return AuthService(db)
