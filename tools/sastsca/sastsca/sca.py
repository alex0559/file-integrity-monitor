# -*- coding: utf-8 -*-
"""SCA: сопоставление прямых зависимостей проекта с базой уязвимостей OSV.

Схема работы:
1. парсеры манифестов дают список Dependency (name/ecosystem/version);
2. каждая зависимость с известной версией запрашивается в OSV
   (POST https://api.osv.dev/v1/query);
3. ответы кэшируются в локальный JSON-кэш (.sastsca-cache) с TTL,
   поэтому повторный прогон не требует сети;
4. при недоступности сети используется офлайн-база (.sastsca-osv.json),
   а если её нет — в отчёт попадает предупреждение, прогон не падает.

Каждая уязвимость превращается в Finding с category="SCA", CVE-идентификатором
и рекомендуемой безопасной версией (из ranges.events.fixed).
"""

from __future__ import annotations

import hashlib
import json
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple
from urllib import error as urlerror
from urllib import request as urlrequest

from .models import Dependency, Finding, normalize_severity

OSV_QUERY_URL = "https://api.osv.dev/v1/query"
CACHE_VERSION = 1


def _cache_key(ecosystem: str, name: str, version: str) -> str:
    raw = "%s|%s|%s" % (ecosystem.lower(), name.lower(), version)
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:32]


def _fixed_version(vuln: Dict[str, Any], ecosystem: str, name: str) -> Optional[str]:
    """Первая версия с исправлением, пересекающаяся с пакетом."""
    for affected in vuln.get("affected") or []:
        package = affected.get("package") or {}
        if str(package.get("name", "")).lower() != name.lower():
            continue
        if ecosystem and str(package.get("ecosystem", "")).lower() != ecosystem.lower():
            continue
        for rng in affected.get("ranges") or []:
            for event in rng.get("events") or []:
                fixed = event.get("fixed")
                if fixed:
                    return str(fixed)
    return None


def _severity(vuln: Dict[str, Any]) -> str:
    """Уровень важности: database_specific, затем CVSS-вектор, затем эвристика."""
    database_specific = vuln.get("database_specific") or {}
    value = database_specific.get("severity")
    if value:
        return normalize_severity(str(value))
    for severity in vuln.get("severity") or []:
        score = str(severity.get("score", ""))
        vector_severity = _cvss_base_severity(score)
        if vector_severity:
            return vector_severity
        try:
            numeric = float(score)
        except ValueError:
            continue
        return _from_cvss_score(numeric)
    if any("CRITICAL" == str(alias).upper() for alias in vuln.get("aliases") or []):
        return "CRITICAL"
    return "MEDIUM"


def _from_cvss_score(score: float) -> str:
    if score >= 9.0:
        return "CRITICAL"
    if score >= 7.0:
        return "HIGH"
    if score >= 4.0:
        return "MEDIUM"
    return "LOW"


def _cvss_base_severity(vector: str) -> Optional[str]:
    """Грубая оценка по CVSS v3-вектору: только для сортировки находок."""
    if not vector.startswith("CVSS:3"):
        return None
    metrics = {}
    for part in vector.split("/")[1:]:
        key, _, value = part.partition(":")
        metrics[key] = value
    if metrics.get("C") == "H" and metrics.get("I") == "H":
        return "CRITICAL"
    if "H" in (metrics.get("C"), metrics.get("I"), metrics.get("A")):
        return "HIGH"
    if "L" in (metrics.get("C"), metrics.get("I"), metrics.get("A")):
        return "MEDIUM"
    return "LOW"


def _cwe_list(vuln: Dict[str, Any]) -> List[str]:
    result: List[str] = []
    database_specific = vuln.get("database_specific") or {}
    for cwe in database_specific.get("cwe_ids") or []:
        text = str(cwe).strip()
        if text and text not in result:
            result.append(text)
    return result


def vuln_id(vuln: Dict[str, Any]) -> str:
    """Предпочтителен CVE-идентификатор, иначе родной ID OSV."""
    aliases = [str(a) for a in vuln.get("aliases") or []]
    for alias in aliases:
        if alias.startswith("CVE-"):
            return alias
    identifier = str(vuln.get("id", ""))
    return identifier or "OSV-UNKNOWN"


@dataclass
class ScaResult:
    """Итог SCA-этапа: находки, статус и служебные сообщения."""

    findings: List[Finding] = field(default_factory=list)
    dependencies: List[Dependency] = field(default_factory=list)
    warnings: List[str] = field(default_factory=list)
    status: str = "disabled"
    queried: int = 0
    cached: int = 0
    from_cache_only: bool = False


def _dependency_line(dep: Dependency) -> int:
    return max(int(dep.line or 0), 1)


def _vuln_to_finding(dep: Dependency, vuln: Dict[str, Any]) -> Finding:
    identifier = vuln_id(vuln)
    aliases = [str(a) for a in vuln.get("aliases") or [] if str(a) != identifier]
    fixed = _fixed_version(vuln, dep.ecosystem, dep.name)
    cwes = _cwe_list(vuln)
    summary = str(vuln.get("summary") or vuln.get("details") or "").strip()
    if len(summary) > 300:
        summary = summary[:297] + "..."
    return Finding(
        rule_id="SCA001",
        title="Уязвимая зависимость %s %s" % (dep.name, dep.version or "(версия не закреплена)"),
        severity=_severity(vuln),
        confidence="HIGH",
        category="SCA",
        cwe=", ".join(cwes),
        level="manifest",
        file=dep.source or "(manifest)",
        line=_dependency_line(dep),
        column=1,
        message="%s: %s" % (identifier, summary or "уязвимость в пакете %s" % dep.name),
        snippet="%s==%s" % (dep.name, dep.version) if dep.version else str(dep.specifier),
        extra={
            "package": dep.name,
            "ecosystem": dep.ecosystem,
            "version": dep.version,
            "vulnerability_id": identifier,
            "aliases": aliases,
            "fixed_version": fixed,
            "recommendation": (
                "обновите %s до %s или новее" % (dep.name, fixed)
                if fixed
                else "безопасная версия не определена: проверьте OSV вручную"
            ),
            "osv_id": str(vuln.get("id", "")),
        },
    )


class OsvCache:
    """Локальный кэш ответов OSV: один JSON-файл на запрос, TTL в часах."""

    def __init__(self, directory: Path, ttl_hours: float = 24.0) -> None:
        self.directory = Path(directory)
        self.ttl_seconds = max(float(ttl_hours), 0.0) * 3600.0

    def _path(self, key: str) -> Path:
        return self.directory / ("osv-%s.json" % key)

    def get(self, ecosystem: str, name: str, version: str) -> Optional[List[Dict[str, Any]]]:
        path = self._path(_cache_key(ecosystem, name, version))
        if not path.is_file():
            return None
        try:
            age = time.time() - path.stat().st_mtime
            if self.ttl_seconds and age > self.ttl_seconds:
                return None
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return None
        if not isinstance(data, dict) or data.get("version") != CACHE_VERSION:
            return None
        vulns = data.get("vulns")
        return vulns if isinstance(vulns, list) else None

    def put(self, ecosystem: str, name: str, version: str, vulns: List[Dict[str, Any]]) -> None:
        try:
            self.directory.mkdir(parents=True, exist_ok=True)
            payload = {"version": CACHE_VERSION, "ecosystem": ecosystem, "name": name, "package_version": version, "vulns": vulns}
            self._path(_cache_key(ecosystem, name, version)).write_text(
                json.dumps(payload, ensure_ascii=False), encoding="utf-8"
            )
        except OSError:
            pass


class OsvClient:
    """Клиент OSV API с таймаутом, ограничением числа запросов и кэшем."""

    def __init__(
        self,
        cache_dir: Path,
        cache_ttl_hours: float = 24.0,
        timeout: float = 10.0,
        max_queries: int = 40,
        online: bool = True,
    ) -> None:
        self.cache = OsvCache(cache_dir, cache_ttl_hours)
        self.timeout = max(float(timeout), 1.0)
        self.max_queries = max(int(max_queries), 0)
        self.online = online
        self.requests_made = 0
        self.last_error: Optional[str] = None

    def query(self, ecosystem: str, name: str, version: str) -> Optional[List[Dict[str, Any]]]:
        """Возвращает список уязвимостей или None, если запрос невозможен."""
        if not self.online:
            return None
        if self.requests_made >= self.max_queries:
            self.last_error = "достигнут предел запросов к OSV (%d)" % self.max_queries
            return None
        payload = json.dumps(
            {"package": {"name": name, "ecosystem": ecosystem}, "version": version}
        ).encode("utf-8")
        request = urlrequest.Request(
            OSV_QUERY_URL,
            data=payload,
            headers={"Content-Type": "application/json", "User-Agent": "sastsca"},
            method="POST",
        )
        self.requests_made += 1
        try:
            with urlrequest.urlopen(request, timeout=self.timeout) as response:
                raw = response.read().decode("utf-8", errors="replace")
        except (urlerror.URLError, OSError, TimeoutError) as exc:
            self.last_error = "OSV недоступен: %s" % exc
            return None
        try:
            data = json.loads(raw or "{}")
        except json.JSONDecodeError:
            self.last_error = "OSV вернул некорректный JSON"
            return None
        vulns = data.get("vulns") or []
        if not isinstance(vulns, list):
            return []
        return vulns


class ScaScanner:
    """Сопоставляет зависимости проекта с OSV, кэшем и офлайн-базой."""

    def __init__(
        self,
        root: Path,
        config: Optional[Dict[str, Any]] = None,
        client: Optional[OsvClient] = None,
    ) -> None:
        self.root = Path(root)
        self.config = dict(config or {})
        self.enabled = bool(self.config.get("enabled", True))
        self.offline_data = str(self.config.get("offline_data") or ".sastsca-osv.json")
        cache_dir = self.root / str(self.config.get("cache_dir") or ".sastsca-cache")
        self.client = client or OsvClient(
            cache_dir=cache_dir,
            cache_ttl_hours=float(self.config.get("cache_ttl_hours", 24) or 24),
            timeout=float(self.config.get("timeout", 10) or 10),
            max_queries=int(self.config.get("max_queries", 40) or 40),
            online=bool(self.config.get("online", True)),
        )
        self._offline: Optional[Dict[str, List[Dict[str, Any]]]] = None

    # --- офлайн-база ---------------------------------------------------
    def offline_db(self) -> Dict[str, List[Dict[str, Any]]]:
        if self._offline is not None:
            return self._offline
        self._offline = {}
        path = self.root / self.offline_data
        if not path.is_file():
            return self._offline
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return self._offline
        if isinstance(data, dict):
            for key, value in data.items():
                if isinstance(value, list):
                    self._offline[str(key)] = value
        return self._offline

    @staticmethod
    def _offline_lookup(
        db: Dict[str, List[Dict[str, Any]]], ecosystem: str, name: str, version: str
    ) -> List[Dict[str, Any]]:
        keys = ("%s/%s/%s" % (ecosystem, name, version), "%s:%s:%s" % (ecosystem, name, version))
        for key in keys:
            if key in db:
                return db[key]
        return []

    # --- основной проход -----------------------------------------------
    def scan(self, dependencies: Sequence[Dependency]) -> ScaResult:
        if not self.enabled:
            return ScaResult(dependencies=list(dependencies), status="disabled")
        result = ScaResult(dependencies=list(dependencies), status="ok")
        if not dependencies:
            result.status = "no-manifests"
            return result

        offline_db = self.offline_db()
        network_down = False
        for dep in dependencies:
            if not dep.version:
                continue
            vulns = self.client.cache.get(dep.ecosystem, dep.name, dep.version)
            if vulns is not None:
                result.cached += 1
            elif network_down or not self.client.online:
                vulns = self._offline_lookup(offline_db, dep.ecosystem, dep.name, dep.version)
                result.from_cache_only = True
            else:
                vulns = self.client.query(dep.ecosystem, dep.name, dep.version)
                if vulns is None:
                    network_down = True
                    if self.client.last_error:
                        result.warnings.append(self.client.last_error)
                    vulns = self._offline_lookup(offline_db, dep.ecosystem, dep.name, dep.version)
                    result.from_cache_only = True
                else:
                    result.queried += 1
                    self.client.cache.put(dep.ecosystem, dep.name, dep.version, vulns)
            for vuln in vulns or []:
                result.findings.append(_vuln_to_finding(dep, vuln))

        if result.from_cache_only:
            result.status = "offline"
            result.warnings.append(
                "SCA выполнен по локальным данным: часть зависимостей не проверена через OSV"
            )
        if not result.findings and not offline_db and result.queried == 0 and result.cached == 0:
            result.status = "offline"
        return result


__all__ = [
    "OSV_QUERY_URL",
    "OsvCache",
    "OsvClient",
    "ScaScanner",
    "ScaResult",
    "vuln_id",
    "_fixed_version",
    "_severity",
]
