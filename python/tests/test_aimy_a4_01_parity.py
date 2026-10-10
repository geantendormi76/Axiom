# -*- coding: utf-8 -*-
"""
A4-01 differential parity harness for the first Aimy research-logic migration batch.

Two-phase design:
  RED  (lock Aimy original behavior)  -- asserts known-good values from the Aimy
        reference implementation loaded from an isolated temp checkout.
  PARITY (Aimy reference == Axiom migrated) -- strict structural equality on the
        SAME deterministic fixtures.

Aimy reference modules are loaded via importlib from a fixed temp checkout
(AIMY_REF_PATH, default /tmp/aimy-ext) so the heavy `tools`/`engine` packages are
never imported. `tools.log_utils` is stubbed to a stdlib logging wrapper.

No network / subprocess / browser / randomness-unseeded anywhere.
"""
import importlib.util
import logging
import os
import random
import sys
import types

import pytest

from aimy_ref_loader import (
    aimy_source_path,
    resolve_aimy_root,
)

AIMY_REF_PATH = resolve_aimy_root()

if not os.path.isdir(AIMY_REF_PATH):
    raise FileNotFoundError(
        "Aimy reference source root not found: %s\n"
        "Set the environment variable AIMY_REFERENCE_ROOT to the locked Aimy "
        "checkout root (e.g. /home/zhz/sources/aimy-skill)."
        % AIMY_REF_PATH
    )

# ---------------------------------------------------------------------------
# Aimy reference loader (isolated, offline)
# ---------------------------------------------------------------------------
def _load_aimy(modname: str, relpath: str):
    """Load a single Aimy source file as a standalone module (no package chain)."""
    path = aimy_source_path(relpath)
    if not os.path.isfile(path):
        return None
    # stub the only external Aimy dependency used by semantic_diff
    if "tools.log_utils" not in sys.modules:
        stub = types.ModuleType("tools.log_utils")
        stub.get_logger = lambda name: logging.getLogger(name)
        sys.modules["tools.log_utils"] = stub
    spec = importlib.util.spec_from_file_location(modname, path)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[modname] = mod
    spec.loader.exec_module(mod)
    return mod


aimy_cvss = _load_aimy("aimy_ref_cvss", "engine/cvss.py")
aimy_mut = _load_aimy("aimy_ref_payload_mut", "tools/payload_mutator.py")
aimy_sem = _load_aimy("aimy_ref_sem", "tools/semantic_diff.py")

# Axiom migrated modules (imported lazily so RED tests run even pre-migration).
try:
    from axiom.findings import cvss as ax_cvss
    from axiom.oracle.payloads import payload_mutator as ax_mut
    from axiom.oracle import semantic_diff as ax_sem
    AXIOM_AVAILABLE = True
except Exception:  # pragma: no cover - migration not yet applied
    ax_cvss = ax_mut = ax_sem = None
    AXIOM_AVAILABLE = False


def _norm(obj):
    import dataclasses
    if dataclasses.is_dataclass(obj):
        return dataclasses.asdict(obj)
    return obj


# ---------------------------------------------------------------------------
# Shared deterministic fixtures
# ---------------------------------------------------------------------------
CVS_ALLN = "AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N"
CVS_HIGH = "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
CVS_INVALID = "AV:X/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
CVS_XSS = "AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N"


# ===========================================================================
# RED: lock Aimy original behavior (no Axiom dependency)
# ===========================================================================
@pytest.mark.skipif(aimy_cvss is None, reason="Aimy reference checkout not found")
class TestRedCvv:
    def test_all_n_score_zero(self):
        assert aimy_cvss.cvss_base_score(CVS_ALLN) == 0.0

    def test_high_score_is_large_float(self):
        s = aimy_cvss.cvss_base_score(CVS_HIGH)
        assert isinstance(s, float)
        assert s > 9.0

    def test_invalid_vector_raises(self):
        with pytest.raises(ValueError):
            aimy_cvss.cvss_base_score(CVS_INVALID)

    def test_round_up(self):
        assert aimy_cvss.round_up(9.64) == 9.7
        assert aimy_cvss.round_up(8.05) == 8.1
        assert aimy_cvss.round_up(0.0) == 0.0

    def test_vector_for_known_and_unknown(self):
        assert aimy_cvss.cvss_vector_for("sqli") == CVS_HIGH
        assert aimy_cvss.cvss_vector_for("does_not_exist") == CVS_HIGH


@pytest.mark.skipif(aimy_mut is None, reason="Aimy reference checkout not found")
class TestRedPayloadMut:
    def test_mutate_param_name(self):
        assert aimy_mut.mutate_param_name("id") == [
            "id", "ID", "id", "Id", "id[]", "id=", "_id", "id_",
        ]

    def test_mutate_value(self):
        assert aimy_mut.mutate_value("x") == [
            "x", "'x'", '"x"', "X", "x", "x ", "\tx", "\nx", "\rx", " x ",
        ]

    def test_encoders(self):
        assert aimy_mut.encode_payload("abc", "raw") == "abc"
        assert aimy_mut.encode_payload("abc", "url") == "abc"
        assert aimy_mut.encode_payload("abc", "b64") == "YWJj"
        assert aimy_mut.encode_payload("abc", "hex") == "%61%62%63"
        assert aimy_mut.encode_payload("abc", "unicode") == "\\u0061\\u0062\\u0063"

    def test_encode_unknown_method_falls_back_to_raw(self):
        assert aimy_mut.encode_payload("abc", "nope") == "abc"

    def test_inject_at_position(self):
        assert aimy_mut.inject_at_position("base", "inj", "prefix") == "injbase"
        assert aimy_mut.inject_at_position("base", "inj", "suffix") == "baseinj"
        assert aimy_mut.inject_at_position("base", "inj", "replace") == "inj"
        assert aimy_mut.inject_at_position("base", "inj", "weird") == "baseinj"

    def test_random_string_deterministic_when_seeded(self):
        random.seed(1234)
        a = aimy_mut.random_string(8)
        random.seed(1234)
        b = aimy_mut.random_string(8)
        assert a == b
        assert len(a) == 8
        allowed = set("abcdefghijklmnopqrstuvwxyz0123456789")
        assert set(a) <= allowed


@pytest.mark.skipif(aimy_sem is None, reason="Aimy reference checkout not found")
class TestRedSemanticDiff:
    def test_identical_json_no_meaningful(self):
        r = aimy_sem.SemanticDiffEngine().diff_json('{"a":1}', '{"a":1}')
        assert r.has_meaningful_diff is False
        assert r.diff_entries == []

    def test_sensitive_key_is_meaningful_critical(self):
        r = aimy_sem.SemanticDiffEngine().diff_json(
            '{"password":"secret"}', '{"password":"hacked"}'
        )
        assert r.has_meaningful_diff is True
        assert any(e.significance == "critical" for e in r.diff_entries)

    def test_noise_timestamp_ignored(self):
        r = aimy_sem.SemanticDiffEngine().diff_json(
            '{"timestamp":1234567890123,"x":1}',
            '{"timestamp":1234567890124,"x":1}',
        )
        assert r.has_meaningful_diff is False
        assert any(e.is_noise for e in r.noise_entries)

    def test_non_json_is_meaningful(self):
        r = aimy_sem.SemanticDiffEngine().diff_json("{bad", "also{bad")
        assert r.has_meaningful_diff is True
        assert r.summary == "non-json response"

    def test_type_mismatch(self):
        # top-level container types are equal (dict vs dict); the value-type
        # difference is captured on the DiffEntry, not structural_changes.
        r = aimy_sem.SemanticDiffEngine().diff_json('{"a":1}', '{"a":"1"}')
        assert r.has_meaningful_diff is True
        assert any(e.type == "integer" for e in r.diff_entries)

    def test_small_numeric_diff_is_noise(self):
        r = aimy_sem.SemanticDiffEngine().diff_json('{"n":100}', '{"n":105}')
        assert r.has_meaningful_diff is False
        # Aimy marks sub-10% numeric deltas as significance "low" but leaves
        # is_noise=False (default); lock that exact behavior.
        assert any(e.significance == "low" for e in r.noise_entries)

    def test_text_length_diff(self):
        r = aimy_sem.SemanticDiffEngine().diff_text("AAAA", "AAAAA")
        assert r.has_meaningful_diff is True
        assert r.length_diff == 1

    def test_text_identical(self):
        r = aimy_sem.SemanticDiffEngine().diff_text("hello", "hello")
        assert r.has_meaningful_diff is False
        assert r.length_diff == 0


# ===========================================================================
# PARITY: Axiom migrated == Aimy reference on identical fixtures
# ===========================================================================
@pytest.mark.skipif(not AXIOM_AVAILABLE, reason="Axiom modules not migrated yet")
class TestParityCvv:
    def test_all_n(self):
        assert ax_cvss.cvss_base_score(CVS_ALLN) == aimy_cvss.cvss_base_score(CVS_ALLN) == 0.0

    def test_high(self):
        assert ax_cvss.cvss_base_score(CVS_HIGH) == aimy_cvss.cvss_base_score(CVS_HIGH)

    def test_xss(self):
        assert ax_cvss.cvss_base_score(CVS_XSS) == aimy_cvss.cvss_base_score(CVS_XSS)

    def test_invalid_raises_same(self):
        with pytest.raises(ValueError):
            aimy_cvss.cvss_base_score(CVS_INVALID)
        with pytest.raises(ValueError):
            ax_cvss.cvss_base_score(CVS_INVALID)

    def test_vector_for(self):
        assert ax_cvss.cvss_vector_for("sqli") == aimy_cvss.cvss_vector_for("sqli")
        assert ax_cvss.cvss_vector_for("zzz") == aimy_cvss.cvss_vector_for("zzz")

    def test_round_up(self):
        for v in (0.0, 8.05, 9.64, 10.0, 0.05):
            assert ax_cvss.round_up(v) == aimy_cvss.round_up(v)


@pytest.mark.skipif(not AXIOM_AVAILABLE, reason="Axiom modules not migrated yet")
class TestParityPayloadMut:
    def test_mutate_param_name(self):
        assert ax_mut.mutate_param_name("id") == aimy_mut.mutate_param_name("id")

    def test_mutate_value(self):
        assert ax_mut.mutate_value("x") == aimy_mut.mutate_value("x")

    @pytest.mark.parametrize("method", ["raw", "url", "double_url", "b64", "hex", "unicode", "nope"])
    def test_encoders(self, method):
        assert ax_mut.encode_payload("abc def/&", method) == aimy_mut.encode_payload("abc def/&", method)

    @pytest.mark.parametrize("pos", ["prefix", "suffix", "replace", "weird"])
    def test_inject(self, pos):
        assert ax_mut.inject_at_position("base", "inj", pos) == aimy_mut.inject_at_position("base", "inj", pos)

    def test_random_string_seeded_parity(self):
        random.seed(2024)
        a = ax_mut.random_string(10)
        random.seed(2024)
        b = aimy_mut.random_string(10)
        assert a == b
        assert len(a) == 10


@pytest.mark.skipif(not AXIOM_AVAILABLE, reason="Axiom modules not migrated yet")
class TestParitySemanticDiff:
    def _run(self, fn, *a, **k):
        ra = fn(*a, **k)
        rb = fn(*a, **k)
        return ra, rb

    def test_parity_identical_json(self):
        e_ax = ax_sem.SemanticDiffEngine()
        e_ay = aimy_sem.SemanticDiffEngine()
        ra = e_ax.diff_json('{"a":1,"b":{"c":2}}', '{"a":1,"b":{"c":2}}')
        rb = e_ay.diff_json('{"a":1,"b":{"c":2}}', '{"a":1,"b":{"c":2}}')
        assert _norm(ra) == _norm(rb)

    def test_parity_sensitive(self):
        e_ax = ax_sem.SemanticDiffEngine()
        e_ay = aimy_sem.SemanticDiffEngine()
        ra = e_ax.diff_json('{"password":"secret","token":"abc"}', '{"password":"hacked","token":"xyz"}')
        rb = e_ay.diff_json('{"password":"secret","token":"abc"}', '{"password":"hacked","token":"xyz"}')
        assert _norm(ra) == _norm(rb)

    def test_parity_noise(self):
        e_ax = ax_sem.SemanticDiffEngine()
        e_ay = aimy_sem.SemanticDiffEngine()
        ra = e_ax.diff_json('{"timestamp":1234567890123,"x":1}', '{"timestamp":1234567890124,"x":1}')
        rb = e_ay.diff_json('{"timestamp":1234567890123,"x":1}', '{"timestamp":1234567890124,"x":1}')
        assert _norm(ra) == _norm(rb)

    def test_parity_non_json(self):
        e_ax = ax_sem.SemanticDiffEngine()
        e_ay = aimy_sem.SemanticDiffEngine()
        ra = e_ax.diff_json("{bad", "also{bad")
        rb = e_ay.diff_json("{bad", "also{bad")
        assert _norm(ra) == _norm(rb)

    def test_parity_type_mismatch(self):
        e_ax = ax_sem.SemanticDiffEngine()
        e_ay = aimy_sem.SemanticDiffEngine()
        ra = e_ax.diff_json('{"a":1}', '{"a":"1"}')
        rb = e_ay.diff_json('{"a":1}', '{"a":"1"}')
        assert _norm(ra) == _norm(rb)

    def test_parity_small_numeric(self):
        e_ax = ax_sem.SemanticDiffEngine()
        e_ay = aimy_sem.SemanticDiffEngine()
        ra = e_ax.diff_json('{"n":100}', '{"n":105}')
        rb = e_ay.diff_json('{"n":100}', '{"n":105}')
        assert _norm(ra) == _norm(rb)

    def test_parity_nested_list(self):
        e_ax = ax_sem.SemanticDiffEngine()
        e_ay = aimy_sem.SemanticDiffEngine()
        left = '[{"url":"http://a"},{"url":"http://b"}]'
        right = '[{"url":"http://a"},{"url":"http://C"}]'
        ra = e_ax.diff_json(left, right)
        rb = e_ay.diff_json(left, right)
        assert _norm(ra) == _norm(rb)

    def test_parity_text(self):
        e_ax = ax_sem.SemanticDiffEngine()
        e_ay = aimy_sem.SemanticDiffEngine()
        ra = e_ax.diff_text("short", "a-much-longer-string-here")
        rb = e_ay.diff_text("short", "a-much-longer-string-here")
        assert _norm(ra) == _norm(rb)
