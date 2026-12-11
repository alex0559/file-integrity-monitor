# -*- coding: utf-8 -*-
"""Тесты CLI: коды возврата 0/1/2 и форматы отчётов."""

from __future__ import annotations

import json
from pathlib import Path

from sastsca import cli


def write(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def test_clean_project_exits_zero(tmp_path: Path, capsys) -> None:
    write(tmp_path / "app.py", "def add(a, b):\n    return a + b\n")
    code = cli.main(["scan", "--path", str(tmp_path), "--format", "json", "--no-sca"])
    assert code == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["findings"] == []
    assert payload["schema_version"] == "1.0"


def test_findings_above_threshold_exit_one(tmp_path: Path, capsys) -> None:
    write(tmp_path / "app.py", "def run(data):\n    return eval(data)\n")
    code = cli.main(["scan", "--path", str(tmp_path), "--format", "json", "--no-sca", "--fail-on", "high"])
    assert code == 1
    payload = json.loads(capsys.readouterr().out)
    assert payload["summary"]["by_severity"]["HIGH"] >= 1


def test_high_threshold_lowers_exit_code_for_low_findings(tmp_path: Path, capsys) -> None:
    write(tmp_path / "app.py", "def f():\n    try:\n        pass\n    except:\n        pass\n")
    code = cli.main(["scan", "--path", str(tmp_path), "--format", "md", "--no-sca", "--fail-on", "critical"])
    assert code == 0
    assert "Отчёт SAST/SCA" in capsys.readouterr().out


def test_missing_path_exits_two(capsys) -> None:
    code = cli.main(["scan", "--path", "no-such-directory-42", "--no-sca"])
    assert code == 2
    assert "не существует" in capsys.readouterr().err


def test_markdown_report_contains_finding_table(tmp_path: Path, capsys) -> None:
    write(tmp_path / "crypto.py", "import hashlib\nhashlib.sha1(b'x')\n")
    code = cli.main(
        ["scan", "--path", str(tmp_path), "--format", "md", "--no-sca", "--fail-on", "medium"]
    )
    output = capsys.readouterr().out
    assert code == 1
    assert "PY007" in output
    assert "CWE-327" in output


def test_output_file_written(tmp_path: Path, capsys) -> None:
    write(tmp_path / "app.py", "print(1)\n")
    destination = tmp_path / "reports" / "sast.json"
    code = cli.main([
        "scan", "--path", str(tmp_path), "--format", "json",
        "--no-sca", "--output", str(destination),
    ])
    assert code == 0
    assert json.loads(destination.read_text(encoding="utf-8"))["schema_version"] == "1.0"


def test_nosec_marker_suppresses_finding(tmp_path: Path, capsys) -> None:
    write(tmp_path / "app.py", "password = 'HardCodedValue'  # nosec PY006\n")
    code = cli.main(["scan", "--path", str(tmp_path), "--format", "json", "--no-sca"])
    assert code == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["findings"] == []
    assert payload["stats"]["suppressed"] == 1


def test_disabled_rule_is_not_applied(tmp_path: Path, capsys) -> None:
    write(tmp_path / "app.py", "import hashlib\nhashlib.md5(b'x')\n")
    config = tmp_path / ".sastsca.yml"
    config.write_text("rules:\n  disabled:\n    - PY007\nfail_on: critical\n", encoding="utf-8")
    code = cli.main(["scan", "--path", str(tmp_path), "--format", "json", "--no-sca"])
    assert code == 0
    assert json.loads(capsys.readouterr().out)["findings"] == []
