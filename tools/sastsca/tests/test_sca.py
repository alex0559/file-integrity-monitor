# -*- coding: utf-8 -*-
"""Тесты разбора манифестов и сопоставления с OSV (без сети)."""

from __future__ import annotations

from pathlib import Path

from sastsca.parsers import PackageJsonParser, RequirementsParser, parse_manifests
from sastsca.sca import OsvCache, ScaScanner, _fixed_version, _severity, vuln_id

VULN = {
    "id": "GHSA-9hjg-9r4m-mvj7",
    "aliases": ["CVE-2024-47081"],
    "summary": "Test vulnerability",
    "database_specific": {"severity": "MODERATE", "cwe_ids": ["CWE-522"]},
    "affected": [
        {
            "package": {"name": "requests", "ecosystem": "PyPI"},
            "ranges": [{"events": [{"introduced": "0"}, {"fixed": "2.32.0"}]}],
        }
    ],
}


def test_requirements_parser_reads_pins() -> None:
    text = "# комментарий\nrequests==2.19.0\nFlask>=2.0\nflask-sqlalchemy\n"
    deps = RequirementsParser().parse_text(text)
    assert [(d.name, d.version) for d in deps] == [
        ("requests", "2.19.0"),
        ("flask", None),
        ("flask-sqlalchemy", None),
    ]
    assert deps[0].line == 2
    assert deps[0].ecosystem == "PyPI"


def test_package_json_parser_reads_dependencies(tmp_path: Path) -> None:
    path = tmp_path / "package.json"
    path.write_text(
        '{"dependencies": {"lodash": "^4.17.21"}, "devDependencies": {"jest": "29.0.0"}}',
        encoding="utf-8",
    )
    deps = PackageJsonParser().parse(path)
    assert sorted((d.name, d.version) for d in deps) == [("jest", "29.0.0"), ("lodash", "4.17.21")]


def test_parse_manifests_finds_both_files(tmp_path: Path) -> None:
    (tmp_path / "requirements.txt").write_text("requests==2.19.0\n", encoding="utf-8")
    (tmp_path / "package.json").write_text('{"dependencies": {}}', encoding="utf-8")
    manifests = parse_manifests(tmp_path)
    assert sorted(manifests) == ["package.json", "requirements.txt"]


def test_vuln_helpers_extract_fields() -> None:
    assert vuln_id(VULN) == "CVE-2024-47081"
    assert _severity(VULN) == "MEDIUM"
    assert _fixed_version(VULN, "PyPI", "requests") == "2.32.0"


def test_sca_scanner_uses_cache(tmp_path: Path) -> None:
    cache = OsvCache(tmp_path / ".sastsca-cache", ttl_hours=24)
    cache.put("PyPI", "requests", "2.19.0", [VULN])
    dependencies = RequirementsParser().parse_text("requests==2.19.0\n")
    result = ScaScanner(tmp_path, {"enabled": True, "online": False}).scan(dependencies)
    assert result.status == "ok"
    assert result.cached == 1
    assert len(result.findings) == 1
    finding = result.findings[0]
    assert finding.category == "SCA"
    assert finding.extra["vulnerability_id"] == "CVE-2024-47081"
    assert finding.extra["fixed_version"] == "2.32.0"
    assert finding.cwe == "CWE-522"
