# -*- coding: utf-8 -*-
"""
A4-NEXT10: Aimy `tools/sqli_oob.py` -> Axiom canonical Oracle/Detector layer
PRE-MIGRATION RED CONTRACT (ARCHAEOLOGY + BOUNDARY AUDIT)

Scope (this atomic step only)
-----------------------------
Freeze the *migration requirement* for the Aimy ``tools/sqli_oob.SQLiOOB`` /
``tools.sqli_oob.check`` OOB-SQLi capability. This file does NOT migrate
production code and does NOT implement the GREEN destination. It asserts,
against:

  (a) the canonical destination module ``axiom.oracle.detectors.sqli_oob``
      (does not exist yet -> EXPECTED_RED for existence/entry clauses), and
  (b) the pre-migration Aimy source snapshot
      (``/tmp/aimy-ext/tools/sqli_oob.py``, sha256
      430ac7cb3ff6615fbfdb2446fe33ebfec908e93b9848def8ab5b5c9cc1eae71a),

which architecture-boundary invariants the *migrated* detector must satisfy.

Every failing clause is classified as either:

  * EXPECTED_RED   -- the invariant is currently violated by the un-migrated
                      Aimy source (direct requests egress, own HTTPServer
                      thread, OOB verdict decoupled from callback, self-cert /
                      no PromotionGate). It flips GREEN only after the
                      production migration, which is OUT OF SCOPE here.
  * UNEXPECTED_FAILURE -- a pure-algorithm / invariant clause that must already
                      hold and therefore signals a real defect.
  * GREEN          -- the invariant already holds.

OFFLINE GUARANTEE
-----------------
No real network egress is performed. Any injected transport is an in-memory
harness shaped like the canonical ``HttpTransport`` response path. The Aimy
``OOBListener`` HTTPServer is monkeypatched out of existence for the behaviour
clauses so that no real socket is bound during the run.
"""
from __future__ import annotations

import ast
import importlib.util
import os
import sys
import types

import pytest

from aimy_ref_loader import require_aimy_source

# ---------------------------------------------------------------------------
# Canonical Axiom execution-boundary imports (the contract surface)
# ---------------------------------------------------------------------------
# Import an already-migrated canonical detector FIRST to fully initialize the
# axiom package graph and avoid the transport<->curl_adapter<->brain circular
# import at collection.
from axiom.oracle.detectors.sql_injection import check as _sql_check_ref  # noqa: F401

from axiom.tools.transport import HttpTransport, TransportResponse  # noqa: F401
from axiom.tools.contracts import (  # noqa: F401
    ToolRequest,
    ToolResult,
    ToolType,
    HttpSendSpec,
)

# ---------------------------------------------------------------------------
# Source identity
# ---------------------------------------------------------------------------
AIMY_SRC_PATH = require_aimy_source("tools/sqli_oob.py")
AIMY_SHA256 = "430ac7cb3ff6615fbfdb2446fe33ebfec908e93b9848def8ab5b5c9cc1eae71a"

# clause-id -> classification intent (written at runtime to the results file)
_CLASSIFICATION = {}


class ExpectedRed(AssertionError):
    """A clause that is *expected* to fail against the un-migrated source."""


def red_clause(clause_id: str):
    def deco(fn):
        _CLASSIFICATION[fn.__name__] = clause_id
        return fn
    return deco


def _expect_red(cond: bool, clause_id: str, msg: str) -> None:
    """Assert ``cond``. If it fails, raise ExpectedRed (EXPECTED_RED)."""
    if not cond:
        raise ExpectedRed("[%s] %s" % (clause_id, msg))


def _expect_true(cond: bool, clause_id: str, msg: str) -> None:
    """Assert ``cond`` as a hard invariant. Failure is UNEXPECTED_FAILURE."""
    if not cond:
        raise AssertionError("[%s] %s" % (clause_id, msg))


# ---------------------------------------------------------------------------
# Offline harness: a session shaped like the canonical HttpTransport path.
# ---------------------------------------------------------------------------
class _Resp:
    def __init__(self, status, text):
        self.status_code = status
        self.text = text
        self.headers = {"Content-Type": "text/html"}


class _FakeCanonicalSess:
    """Records every send as a canonical ToolRequest and returns deterministic
    offline responses. Mirrors the A4-02 execution-boundary harness."""

    def __init__(self, target, call_log, oob_callbacks=None):
        self._target = target
        self._call_log = call_log
        self.verify = True
        self._oob_callbacks = oob_callbacks if oob_callbacks is not None else []

    def _send(self, method, url, payload_bytes=None):
        spec = HttpSendSpec(method=method, url=url, payload_bytes=payload_bytes)
        req = ToolRequest(tool_type=ToolType.CURL, spec=spec)
        self._call_log.append(req)
        resp = self._target(method, url, payload_bytes)
        return TransportResponse(
            status_code=resp.status_code,
            text=resp.text,
            headers=resp.headers,
            raw_bytes=resp.text.encode("utf-8"),
            content_hash="",
        )

    def get(self, url, timeout=None):
        return self._send("GET", url)

    def post(self, url, data=None, timeout=None):
        return self._send("POST", url, payload_bytes=(data or None))


def _oob_like_target(oob_hits):
    """A canonical target that registers an OOB callback only when the injected
    callback store already contains a hit for the probe domain.

    ``oob_hits`` == False  -> no callback ever arrives (clean OOB).
    ``oob_hits`` == True   -> a callback arrives (true OOB).
    """
    def _target(method, url, payload_bytes):
        return _Resp(200, "<html><body>oob probe page</body></html>")
    return _FakeCanonicalSess(_target, [], oob_callbacks=[] if not oob_hits else [
        {"path": "/aHR0cHM", "client": ("10.0.0.9", 53), "time": 1.0}
    ])


# ---------------------------------------------------------------------------
# Offline loader for the Aimy sqli_oob snapshot
# ---------------------------------------------------------------------------
def _load_aimy_sqli_oob():
    _ensure_aimy_periphery()
    spec = importlib.util.spec_from_file_location("aimy_sqli_oob_snapshot", AIMY_SRC_PATH)
    mod = importlib.util.module_from_spec(spec)
    sys.modules["aimy_sqli_oob_snapshot"] = mod
    spec.loader.exec_module(mod)
    return mod


def _ensure_aimy_periphery():
    """Install minimal stubs for the Aimy periphery ``sqli_oob`` imports so the
    module loads offline without the heavy ``tools/__init__.py`` eager import.
    """
    if "tools.log_utils" not in sys.modules:
        m = types.ModuleType("tools.log_utils")

        def _get_logger(name):
            class _L:
                def debug(self, *a, **k):
                    pass

                def info(self, *a, **k):
                    pass

            return _L()

        m.get_logger = _get_logger
        sys.modules["tools.log_utils"] = m
    if "tools.settings" not in sys.modules:
        s = types.ModuleType("tools.settings")
        sc = types.SimpleNamespace(verify_ssl=False, mode="canary", timeout=10, threads=1)
        s.settings = sc
        sys.modules["tools.settings"] = s
    # Minimal ``requests`` stub so the snapshot's top-level ``import requests``
    # resolves offline (the behavioural clauses inject their own sess, so the
    # real requests.Session fallback is never exercised during the run).
    if "requests" not in sys.modules:
        r = types.ModuleType("requests")

        class _Session:
            verify = True

            def get(self, *a, **k):
                return _Resp(200, "ok")

            def post(self, *a, **k):
                return _Resp(200, "ok")

        r.Session = _Session
        sys.modules["requests"] = r


# ---------------------------------------------------------------------------
# AST helpers
# ---------------------------------------------------------------------------
def _imports(tree):
    out = set()
    for n in ast.walk(tree):
        if isinstance(n, ast.Import):
            for a in n.names:
                out.add(a.name.split(".")[0])
        elif isinstance(n, ast.ImportFrom):
            if n.module:
                out.add(n.module.split(".")[0])
    return out


def _has_import(tree, name):
    imps = _imports(tree)
    # match a full dotted import name OR its top-level package (e.g. the
    # ``from http.server import ...`` record adds ``http`` to the import set).
    return name in imps or (name.split(".")[0] in imps)


def _source(tree):
    return ast.get_source_segment("sqli_oob", tree) if False else open(AIMY_SRC_PATH).read()


# ===========================================================================
# (a) CANONICAL DESTINATION EXISTENCE / ENTRY CONTRACT
# ===========================================================================
def test_canonical_destination_module_exists():
    """[sqli-oob-entry-01] The migrated detector must live at
    ``axiom.oracle.detectors.sqli_oob``."""
    try:
        import axiom.oracle.detectors.sqli_oob  # noqa: F401
    except Exception as e:  # pragma: no cover - pre-migration
        raise ExpectedRed("[sqli-oob-entry-01] %s" % e)


def test_canonical_entrypoint_symbol_exists():
    """[sqli-oob-entry-02] The canonical detector must export ``check``."""
    try:
        from axiom.oracle.detectors import sqli_oob as _m
    except Exception:
        raise ExpectedRed("[sqli-oob-entry-02] canonical module not importable yet")
    _expect_true(hasattr(_m, "check"), "sqli-oob-entry-02",
                 "canonical check() symbol missing")


def test_canonical_entrypoint_signature_is_injectable_sess():
    """[sqli-oob-entry-03] The canonical entrypoint must accept an injected
    transport session (HttpTransport-equivalent), not materialise its own."""
    try:
        from axiom.oracle.detectors import sqli_oob as _m
        import inspect
    except Exception:
        raise ExpectedRed("[sqli-oob-entry-03] canonical module not importable yet")
    sig = inspect.signature(_m.check)
    _expect_true("sess" in sig.parameters or "transport" in sig.parameters,
                 "sqli-oob-entry-03",
                 "canonical check() must accept an injected transport session")


# ===========================================================================
# (b) AIMY SOURCE IMPORT / CALL-GRAPH BOUNDARY AUDIT (AST)
# ===========================================================================
_AST = None
try:
    _AST = ast.parse(open(AIMY_SRC_PATH).read())
except Exception:  # pragma: no cover
    _AST = ast.parse("")


@pytest.mark.xfail(reason="sqli-oob-transport-01: un-migrated Aimy imports requests directly (unmigrated OOB egress)")
def test_ast_imports_requests_direct_egress_lib():
    """[sqli-oob-transport-01] POST-MIGRATION INVARIANT: no direct ``requests``
    import. Aimy imports it directly (defect) -> EXPECTED_RED."""
    _expect_red(not _has_import(_AST, "requests"), "sqli-oob-transport-01",
                "Aimy sqli_oob imports requests directly")


@pytest.mark.xfail(reason="sqli-oob-transport-02: un-migrated Aimy imports threading (own listener thread)")
def test_ast_imports_threading_second_executor():
    """[sqli-oob-transport-02] POST-MIGRATION INVARIANT: no ``threading``
    (background listener thread / second executor). Aimy imports it (defect)
    -> EXPECTED_RED."""
    _expect_red(not _has_import(_AST, "threading"), "sqli-oob-transport-02",
                "Aimy sqli_oob imports threading (own listener thread)")


@pytest.mark.xfail(reason="sqli-oob-transport-03: un-migrated Aimy imports http.server.HTTPServer (second transport)")
def test_ast_imports_http_server_own_transport():
    """[sqli-oob-transport-03] POST-MIGRATION INVARIANT: no ``http.server``
    HTTPServer (own HTTP transport / socket). Aimy imports it (defect) ->
    EXPECTED_RED."""
    _expect_red(not _has_import(_AST, "http.server"), "sqli-oob-transport-03",
                "Aimy sqli_oob imports http.server.HTTPServer (second transport)")


@pytest.mark.xfail(reason="sqli-oob-convergence-01: un-migrated Aimy is self-contained (no axiom import)")
def test_ast_no_axiom_import_self_contained():
    """[sqli-oob-convergence-01] POST-MIGRATION INVARIANT: must import the
    ``axiom`` canonical layer. Aimy is self-contained (no axiom import,
    defect) -> EXPECTED_RED."""
    _expect_red(_has_import(_AST, "axiom"), "sqli-oob-convergence-01",
                "Aimy sqli_oob has no axiom imports (self-contained)")


@pytest.mark.xfail(reason="sqli-oob-promotion-01: un-migrated Aimy self-certifies (no PromotionGate/verifier)")
def test_ast_no_promotion_gate_or_independent_verifier():
    """[sqli-oob-promotion-01] POST-MIGRATION INVARIANT: must reference a
    PromotionGate / IndependentVerifier / evidence_store / finding_id. Aimy
    references none (self-certification, defect) -> EXPECTED_RED."""
    src = open(AIMY_SRC_PATH).read()
    for token in ("PromotionGate", "IndependentVerifier", "evidence_store",
                  "finding_id", "Verdict"):
        _expect_red(token in src, "sqli-oob-promotion-01",
                    "Aimy sqli_oob lacks %s (self-certification)" % token)


# ===========================================================================
# (c) BEHAVIOURAL BOUNDARY AUDIT (offline, injected sess)
# ===========================================================================
@pytest.fixture
def aimy_mod():
    return _load_aimy_sqli_oob()


def test_behaviour_check_uses_injected_sess(aimy_mod):
    """[sqli-oob-transport-04] PRE-MIGRATION STATE (GREEN): with an injected
    sess, every egress is recorded on the injected session. The un-migrated
    module already routes through the injected sess when one is provided."""
    mod = aimy_mod
    log = []
    sess = _FakeCanonicalSess(lambda m, u, p: _Resp(200, "ok"), log)
    eng = mod.SQLiOOB(sess=sess, timeout=1.0)
    eng.test_all("http://t/", "id", "oob.local")
    _expect_true(len(log) > 0, "sqli-oob-transport-04",
                 "injected sess received no egress")


@pytest.mark.xfail(reason="sqli-oob-transport-05: un-migrated check(sess=None) materialises a real requests.Session()")
def test_behaviour_fails_closed_without_injected_transport(aimy_mod, monkeypatch):
    """[sqli-oob-transport-05] POST-MIGRATION INVARIANT: ``check(sess=None)``
    must fail closed WITHOUT materialising a real ``requests.Session`` (no
    parallel egress path). Against the un-migrated source a real
    ``requests.Session()`` is created -> EXPECTED_RED."""
    mod = aimy_mod
    created = {"count": 0}

    class _SpySession:
        def __init__(self, *a, **k):
            created["count"] += 1

        verify = True

        def get(self, *a, **k):
            return _Resp(200, "ok")

    orig = sys.modules["requests"].Session
    sys.modules["requests"].Session = _SpySession
    try:
        out = mod.check("http://t/", "id", "oob.local", sess=None, timeout=1.0)
    finally:
        sys.modules["requests"].Session = orig
    _expect_red(created["count"] == 0, "sqli-oob-transport-05",
                "un-migrated check(sess=None) materialises a real requests.Session()")
    _expect_true(out is not None, "sqli-oob-transport-05",
                 "check(sess=None) returned no result")


@pytest.mark.xfail(reason="sqli-oob-oob-01: un-migrated test_all decouples verdict from OOB callback")
def test_behaviour_oob_verdict_requires_actual_callback(aimy_mod):
    """[sqli-oob-oob-01] POST-MIGRATION INVARIANT: an OOB ``vulnerable`` verdict
    must reflect an ACTUAL OOB callback. Against the un-migrated source
    ``test_all`` marks ``vulnerable=True`` on ANY benign GET while its callback
    store is EMPTY -> verdict decoupled from callback -> EXPECTED_RED."""
    mod = aimy_mod
    # Empty callback store: no OOB callback ever arrives for this probe.
    sess = _FakeCanonicalSess(lambda m, u, p: _Resp(200, "ok"), [], oob_callbacks=[])
    eng = mod.SQLiOOB(sess=sess, timeout=1.0)
    eng.start_listener = lambda *a, **k: None
    eng.stop_listener = lambda *a, **k: None
    res = eng.test_all("http://t/", "id", "oob.local")
    _expect_red(res.get("vulnerable") is False, "sqli-oob-oob-01",
                "un-migrated test_all marks vulnerable=True with zero OOB callbacks "
                "(verdict decoupled from callback)")


def test_behaviour_output_is_research_signal_not_canonical_verdict(aimy_mod):
    """[sqli-oob-promotion-01] PRE-MIGRATION STATE (GREEN): the raw
    ``check`` output is a research-signal payload carrying no canonical
    promotion / verification fields (matches the A4 research-signal contract)."""
    mod = aimy_mod
    log = []
    sess = _FakeCanonicalSess(lambda m, u, p: _Resp(200, "ok"), log)
    out = mod.check("http://t/", "id", "oob.local", sess=sess, timeout=1.0)
    forbidden = {"verdict", "promotion_state", "confidence_level_machine",
                 "evidence_store", "promotion_gate"}
    _expect_true(not (forbidden & set(out.keys())), "sqli-oob-promotion-01",
                 "raw check() output carries canonical promotion/verification fields")


# ===========================================================================
# Runner / classification
# ===========================================================================
class _MonkeyPatch:
    """Minimal monkeypatch replacement for the __main__ offline runner."""

    def __init__(self):
        self._undo = []

    def setattr(self, target, name, value):
        self._undo.append((target, name, getattr(target, name, None)))
        setattr(target, name, value)

    def undo(self):
        for target, name, val in reversed(self._undo):
            setattr(target, name, val)
        self._undo.clear()


def _run_all():
    results = {}
    tests = [v for k, v in sorted(globals().items())
             if k.startswith("test_") and callable(v)]
    mp = _MonkeyPatch()
    sys.modules.setdefault("pytest", pytest)
    for t in tests:
        try:
            args = {}
            if "aimy_mod" in t.__code__.co_varnames:
                args["aimy_mod"] = _load_aimy_sqli_oob()
            if "monkeypatch" in t.__code__.co_varnames:
                args["monkeypatch"] = mp
            t(**args)
            results[t.__name__] = "GREEN"
        except ExpectedRed:
            results[t.__name__] = "EXPECTED_RED"
        except Exception as e:  # pragma: no cover - defensive
            results[t.__name__] = "UNEXPECTED_FAILURE:%s" % e
        finally:
            mp.undo()
    return results


if __name__ == "__main__":
    import json
    res = _run_all()
    green = sum(1 for v in res.values() if v == "GREEN")
    ered = sum(1 for v in res.values() if v == "EXPECTED_RED")
    unf = sum(1 for v in res.values() if v.startswith("UNEXPECTED_FAILURE"))
    print(json.dumps(res, indent=2))
    print("total %d | GREEN %d | EXPECTED_RED %d | UNEXPECTED_FAILURE %d"
          % (len(res), green, ered, unf))
    sys.exit(0 if unf == 0 else 1)
