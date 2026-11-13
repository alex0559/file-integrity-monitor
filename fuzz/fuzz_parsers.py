"""Фаззинг парсеров внешних данных.

Запуск на 60 секунд:
    python fuzz/fuzz_parsers.py -max_total_time=60
"""

from __future__ import annotations

import json
import random
import sys
import time
import traceback
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from core.auth_service import password_strength
from core.config_manager import ConfigManager
from core.updater.file_source import FileSource
from core.updater.models import Manifest
from core.updater.signature import SignatureError, SignatureVerifier
from core.updater.updater import version_greater, version_less

CRASH_DIR = Path(__file__).resolve().parent / "crashes"
# TypeError намеренно не в списке: необработанный TypeError — падение.
EXPECTED = (
    ValueError,
    json.JSONDecodeError,
    UnicodeDecodeError,
    SignatureError,
    FileNotFoundError,
    OSError,
    OverflowError,
    RecursionError,
)


def _seconds(argv: list[str]) -> int:
    for arg in argv:
        for prefix in ("-max_total_time=", "--max-total-time=", "--seconds="):
            if arg.startswith(prefix):
                return max(1, int(arg.split("=", 1)[1]))
    return 60


def _text(data: bytes) -> str:
    return data.decode("utf-8", errors="replace")


def _exercise(data: bytes, rng: random.Random, manifest_path: Path) -> None:
    text = _text(data)
    ConfigManager.parse_size(text[:48])
    ConfigManager.parse_period_days(text[:24])
    password_strength(text[:80])
    version_less(text[:24], "1.2.0")
    version_greater("1.2.0", text[:24])
    try:
        SignatureVerifier._decode_sig(text[:120])
    except SignatureError:
        pass

    weird = rng.choice(
        [
            text[:24],
            rng.randint(-5, 10**6),
            None,
            data[:1],
            [rng.randint(0, 9)],
            {"x": text[:8]},
            True,
            False,
        ]
    )
    Manifest.from_dict(
        {
            "version": text[:60],
            "package_size": weird,
            "package_sha256": text[:64],
            "signature": text[:80],
            "min_supported": text[:20],
            "critical": weird,
            "release_date": text[:20],
            "sbom": rng.choice(
                [None, text[:12], {"format": "CycloneDX", "sha256": text[:64]}]
            ),
        }
    )

    manifest_path.write_bytes(data)
    FileSource(manifest_path).load_manifest()


def main(argv: list[str]) -> int:
    duration = _seconds(argv)
    seed = 20261113
    rng = random.Random(seed)
    CRASH_DIR.mkdir(parents=True, exist_ok=True)
    manifest_path = CRASH_DIR / "_manifest_input.json"
    started = time.monotonic()
    deadline = started + duration
    total = 0
    crashes = 0
    first = ""

    while time.monotonic() < deadline:
        size = rng.randint(0, 240)
        data = bytes(rng.getrandbits(8) for _ in range(size))
        total += 1
        try:
            _exercise(data, rng, manifest_path)
        except EXPECTED:
            continue
        except Exception as exc:
            crashes += 1
            if crashes == 1:
                payload = {
                    "exception": type(exc).__name__,
                    "message": str(exc),
                    "input_hex": data.hex(),
                    "traceback": traceback.format_exc(),
                }
                crash_file = CRASH_DIR / "crash-0001.json"
                crash_file.write_text(
                    json.dumps(payload, ensure_ascii=False, indent=2),
                    encoding="utf-8",
                )
                first = (
                    f"{type(exc).__name__}: {exc}\n"
                    f"сохранено: {crash_file}"
                )

    elapsed = time.monotonic() - started
    summary = (
        f"Фаззинг парсеров: {elapsed:.1f} с, seed={seed}\n"
        f"Обработано входов: {total}\n"
        f"Падений: {crashes}\n"
        + (first if first else "Необработанных падений нет.")
    )
    print(summary)
    (Path(__file__).resolve().parent / "last_run.txt").write_text(
        summary + "\n", encoding="utf-8"
    )
    return 1 if crashes else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
