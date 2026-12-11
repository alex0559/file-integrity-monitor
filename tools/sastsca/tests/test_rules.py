# -*- coding: utf-8 -*-
"""Модульные тесты правил SAST: по одному правилу каждого уровня."""

from __future__ import annotations

from pathlib import Path

from sastsca.rules import FileContext
from sastsca.rules.python_rules import ast_rules, regex_rules


def make_context(tmp_path: Path, text: str, name: str = "sample.py") -> FileContext:
    path = tmp_path / name
    path.write_text(text, encoding="utf-8")
    return FileContext(path, name, text)


def test_hardcoded_secret_regex_detects_literal(tmp_path: Path) -> None:
    rule = regex_rules.HardcodedSecretRule()
    context = make_context(tmp_path, 'def connect():\n    password = "S3cr3tValue"\n')
    findings = rule.check(context)
    assert len(findings) == 1
    finding = findings[0]
    assert finding.rule_id == "PY006"
    assert finding.severity == "HIGH"
    assert finding.cwe == "CWE-798"
    assert finding.level == "regex"
    assert finding.line == 2
    assert "S3cr3tValue" not in finding.snippet  # значение маскируется


def test_hardcoded_secret_regex_ignores_env_lookup(tmp_path: Path) -> None:
    rule = regex_rules.HardcodedSecretRule()
    context = make_context(tmp_path, 'password = os.environ["APP_PASSWORD"]\n')
    assert rule.check(context) == []


def test_weak_crypto_regex(tmp_path: Path) -> None:
    rule = regex_rules.WeakCryptoRule()
    context = make_context(tmp_path, "import hashlib\nhashlib.md5(data).hexdigest()\n")
    findings = rule.check(context)
    assert [f.rule_id for f in findings] == ["PY007"]
    assert findings[0].cwe == "CWE-327"


def test_sql_injection_ast_flags_fstring(tmp_path: Path) -> None:
    rule = ast_rules.SqlInjectionRule()
    text = 'def find(conn, name):\n    conn.execute(f"SELECT * FROM users WHERE name=\'{name}\'")\n'
    findings = rule.check(make_context(tmp_path, text))
    assert len(findings) == 1
    assert findings[0].rule_id == "PY001"
    assert findings[0].level == "ast"
    assert findings[0].cwe == "CWE-89"


def test_sql_injection_ast_accepts_parameterized_query(tmp_path: Path) -> None:
    rule = ast_rules.SqlInjectionRule()
    text = 'def find(conn, name):\n    conn.execute("SELECT * FROM users WHERE name=?", (name,))\n'
    assert rule.check(make_context(tmp_path, text)) == []


def test_eval_rule_flags_dynamic_argument(tmp_path: Path) -> None:
    rule = ast_rules.EvalExecRule()
    findings = rule.check(make_context(tmp_path, "eval(user_input)\n"))
    assert [f.rule_id for f in findings] == ["PY002"]


def test_eval_rule_allows_constant_argument(tmp_path: Path) -> None:
    rule = ast_rules.EvalExecRule()
    assert rule.check(make_context(tmp_path, "eval('1 + 1')\n")) == []


def test_broken_syntax_does_not_crash_ast_rule(tmp_path: Path) -> None:
    rule = ast_rules.EvalExecRule()
    assert rule.check(make_context(tmp_path, "def broken(:\n")) == []


def test_bare_except_rule_flags_catch_all(tmp_path: Path) -> None:
    rule = ast_rules.BareExceptRule()
    text = "def f():\n    try:\n        pass\n    except Exception:\n        pass\n"
    findings = rule.check(make_context(tmp_path, text))
    assert [f.rule_id for f in findings] == ["PY005"]


def test_bare_except_rule_ignores_specific_exception(tmp_path: Path) -> None:
    rule = ast_rules.BareExceptRule()
    text = "def f():\n    try:\n        pass\n    except KeyboardInterrupt:\n        pass\n"
    assert rule.check(make_context(tmp_path, text)) == []


# --- точность PY006: тестовый корпус не даёт находок, реальные ключи ловятся всегда ---


def test_hardcoded_secret_regex_ignores_test_fixture_literal(tmp_path: Path) -> None:
    """Литерал-фикстура в тесте (conftest.py) — не секрет продукта."""
    rule = regex_rules.HardcodedSecretRule()
    context = make_context(tmp_path, 'PASSWORD = "Passw0rd!"\n', name="conftest.py")
    assert context.is_test_file() is True
    assert rule.check(context) == []


def test_hardcoded_secret_regex_still_flags_real_token_in_test_file(tmp_path: Path) -> None:
    """Ключ настоящей формы ловится даже в тестовом файле — правило не отключено."""
    rule = regex_rules.HardcodedSecretRule()
    context = make_context(
        tmp_path,
        'TOKEN = "ghp_0123456789abcdefghijABCDEFGHIJ012345"\n',
        name="test_leak.py",
    )
    findings = rule.check(context)
    assert [f.rule_id for f in findings] == ["PY006"]
    assert "ghp_0123456789abcdef" not in findings[0].snippet


def test_hardcoded_secret_regex_still_flags_literal_in_product_code(tmp_path: Path) -> None:
    """В коде продукта короткий литерал по-прежнему находка."""
    rule = regex_rules.HardcodedSecretRule()
    findings = rule.check(make_context(tmp_path, 'password = "Passw0rd!"\n'))
    assert [f.rule_id for f in findings] == ["PY006"]
