"""Property-based тесты: случайные входы не должны ронять чистые функции."""

from __future__ import annotations

from hypothesis import given, settings, strategies as st

from core.auth_service import password_strength
from core.config_manager import ConfigManager
from core.updater.models import Manifest
from core.updater.signature import SignatureError, SignatureVerifier
from core.updater.updater import version_greater, version_less
from integrity_core import FileIntegrityChecker

_CHECKER = FileIntegrityChecker(baseline_path="tests/no-baseline.json")


@settings(max_examples=50, deadline=None)
@given(st.text(max_size=40))
def test_parse_size_never_crashes(raw):
    size = ConfigManager.parse_size(raw)
    assert isinstance(size, int)
    assert size >= 0


@settings(max_examples=50, deadline=None)
@given(st.text(max_size=40))
def test_parse_period_never_crashes(raw):
    days = ConfigManager.parse_period_days(raw)
    assert isinstance(days, int)
    assert days >= 0


@settings(max_examples=40, deadline=None)
@given(st.one_of(st.none(), st.text(max_size=80), st.binary(max_size=40)))
def test_password_strength_never_crashes(password):
    score, label = password_strength(password)
    assert 0 <= score <= 5
    assert isinstance(label, str)


@settings(max_examples=30, deadline=None)
@given(st.text(max_size=120))
def test_hash_string_is_stable(text):
    first = _CHECKER.hash_string(text)
    second = _CHECKER.hash_string(text)
    assert first == second
    assert len(first) == 64


@settings(max_examples=40, deadline=None)
@given(st.text(max_size=24), st.text(max_size=24))
def test_version_compare_is_antisymmetric(left, right):
    less = version_less(left, right)
    greater = version_greater(left, right)
    assert not (less and greater)


@settings(max_examples=40, deadline=None)
@given(st.text(max_size=80))
def test_signature_decoder_rejects_garbage(raw):
    try:
        SignatureVerifier._decode_sig(raw)
    except SignatureError:
        return


_VALUE = st.one_of(
    st.none(),
    st.booleans(),
    st.integers(min_value=-5, max_value=10**6),
    st.floats(allow_nan=False, allow_infinity=False, width=32),
    st.text(max_size=40),
    st.lists(st.integers(min_value=0, max_value=5), max_size=3),
    st.dictionaries(st.text(max_size=8), st.integers(), max_size=2),
)


@settings(max_examples=40, deadline=None)
@given(
    st.dictionaries(
        st.sampled_from(
            [
                "version",
                "package_size",
                "package_sha256",
                "signature",
                "min_supported",
                "critical",
                "release_date",
                "sbom",
            ]
        ),
        _VALUE,
        max_size=6,
    )
)
def test_manifest_from_dict_rejects_or_returns(data):
    try:
        manifest = Manifest.from_dict(data)
    except ValueError:
        return
    assert isinstance(manifest.version, str)
    assert isinstance(manifest.package_size, int)
