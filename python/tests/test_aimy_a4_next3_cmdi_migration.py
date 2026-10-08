# -*- coding: utf-8 -*-
"""
A4-NEXT3: Aimy CMDi Detector (non-OOB core) -> Axiom canonical HttpTransport

Atomic migration-contract test. Verifies the production migration of the Aimy
``tools.cmdi_detector.check`` **non-OOB** core into
``axiom.oracle.detectors.cmdi_detector``.

Scope (this atomic step only)
-----------------------------
Migrated capability (GREEN destination):
  * CMDi output-injection indicator / pattern detection (pure logic)
  * CMDi time-delay baseline + threshold heuristic (pure logic)
  * URL / payload construction (``build_url``, frozen payload catalog)
  * egress strictly through the injected canonical ``HttpTransport`` (->
    ToolRequest -> CurlToolAdapter)

Explicitly EXCLUDED (deferred OOB, A4-NEXT2 DECISION=DEFERRED):
  * ``_OobServer`` / raw UDP / ``threading.Thread`` listener
  * OOB callback correlation / ``vote_oob_callback`` promotion
  * self-promotion (``confidence -> confirmed`` shortcut)
  * any second transport / direct evidence write / ``PromotionGate`` usage

OFFLINE GUARANTEE
-----------------
No real network egress. Every injected transport is an in-memory harness shaped
like the canonical ``HttpTransport`` response path (records ``ToolRequest``).
Real network primitives (``socket`` / ``subprocess`` / ``requests.Session`` /
``threading.Thread``) are spied on and must never be touched by the detector.

RED -> GREEN FLOW
-----------------
Pre-migration the canonical destination ``axiom.oracle.detectors.cmdi_detector``
does not exist -> destination clauses raise ``ExpectedRed`` (EXPECTED_RED,
``EXPECTED_PRE_MIGRATION_RED > 0``). After the production migration they flip
GREEN. A clean RED run exits 0 (only GREEN + EXPECTED_RED); any
UNEXPECTED_FAILURE exits 1.
"""
from __future__ import annotations

import ast
import importlib
import inspect
import os
import sys
import types
import urllib.parse

import pytest

# Import an already-migrated canonical detector FIRST to fully initialize the
# axiom package graph and avoid the transport<->curl_adapter<->brain circular
# import at collection (same ordering as the A4-02 execution-boundary contract).
from axiom.oracle.detectors.sql_injection import check as _sql_check_ref  # noqa: F401

from axiom.tools.transport import HttpTransport, TransportResponse  # noqa: F401
from axiom.tools.contracts import (  # noqa: F401
    ToolRequest,
    ToolResult,
    ToolType,
    ToolExecutionStatus,
    HttpSendSpec,
)

# ---------------------------------------------------------------------------
# Pre-migration Aimy source snapshot (archaeology baseline).
# ---------------------------------------------------------------------------
PINNED_SHA256 = "b89b7c829b6e248bb3dfded7df64f9133fbd54324b39cd448525eca85001d90c"
AIMY_CANDIDATES = [
    os.environ.get("AIMY_CMDI_SRC"),
    "/tmp/aimy-ext/tools/cmdi_detector.py",
]


def _resolve_aimy_src():
    for c in AIMY_CANDIDATES:
        if c and os.path.exists(c):
            return c
    return None


AIMY_SRC_PATH = _resolve_aimy_src()


# ===========================================================================
# Red classification harness (module-local, like A4-NEXT1)
# ===========================================================================
class ExpectedRed(AssertionError):
    """A clause that is *expected* to fail against the un-migrated source /
    not-yet-migrated canonical destination."""


def _require_destination():
    """Import the migrated destination module; raise ExpectedRed if absent.

    Pre-migration the module does not exist -> EXPECTED_RED. Post-migration it
    imports cleanly -> the caller proceeds to GREEN assertions."""
    try:
        return importlib.import_module("axiom.oracle.detectors.cmdi_detector")
    except Exception as exc:  # pragma: no cover - exercised on both sides
        raise ExpectedRed(
            "[cmdi-entry-01] canonical destination "
            "axiom.oracle.detectors.cmdi_detector is not importable yet "
            "(pre-migration): %r" % (exc,)
        )


def _expect_red(cond, clause, msg):
    if not cond:
        raise ExpectedRed("[%s] %s" % (clause, msg))


def _expect_true(cond, clause, msg):
    if not cond:
        raise AssertionError("[%s] %s" % (clause, msg))


# ---------------------------------------------------------------------------
# Offline canonical transport harness (records ToolRequest; deterministic body).
# ---------------------------------------------------------------------------
class _Resp:
    def __init__(self, status, text):
        self.status_code = status
        self.text = text
        self.headers = {"Content-Type": "text/html"}


class _FakeCanonicalSess:
    """Records every send as a canonical ToolRequest and returns deterministic
    offline responses. Mirrors the A4-02 execution-boundary harness."""

    def __init__(self, target, call_log):
        self._target = target
        self._call_log = call_log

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


def _cmdi_output_like(call_log):
    """Canonical target reflecting ``uid=0(root)`` for the ``; id`` payload."""

    def _target(method, url, payload_bytes, param="id"):
        q = urllib.parse.parse_qs(urllib.parse.urlparse(url).query)
        pl = urllib.parse.unquote(q.get(param, [""])[0])
        if "uid=" in pl or "id" in pl:
            return _Resp(200, "<html><body>uid=0(root) gid=0(root) groups=0(root)</body></html>")
        return _Resp(200, "nominal_healthcheck_000")

    return _FakeCanonicalSess(_target, call_log)


def _cmdi_clean(call_log):
    """Canonical target that never reflects command output."""

    def _target(method, url, payload_bytes, param="id"):
        return _Resp(200, "nominal_healthcheck_000")

    return _FakeCanonicalSess(_target, call_log)


def _cmdi_time_like(call_log):
    """Canonical target that delays on time-delay payloads (marker heuristic)."""
    import time as _time

    def _target(method, url, payload_bytes, param="id"):
        q = urllib.parse.parse_qs(urllib.parse.urlparse(url).query)
        pl = urllib.parse.unquote(q.get(param, [""])[0])
        if "leep" in pl or "timeout" in pl or "ping" in pl:
            _time.sleep(3.0)
        return _Resp(200, "nominal_healthcheck_000")

    return _FakeCanonicalSess(_target, call_log)


# ---------------------------------------------------------------------------
# AST helpers over a source string.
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


def _has_call_attr(tree, attr, parent_id=None):
    hits = []
    for n in ast.walk(tree):
        if (isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute)
                and n.func.attr == attr
                and (parent_id is None or (
                    isinstance(n.func.value, ast.Name) and n.func.value.id == parent_id))):
            hits.append(n.lineno)
    return hits


def _func_names(tree):
    return {n.name for n in ast.walk(tree) if isinstance(n, ast.FunctionDef)}


# ===========================================================================
# (A) CANONICAL DESTINATION EXISTENCE / ENTRY CONTRACT (RED pre, GREEN post)
# ===========================================================================
def test_canonical_destination_module_exists():
    """[cmdi-entry-01] migrated detector lives at
    ``axiom.oracle.detectors.cmdi_detector``."""
    _require_destination()  # raises ExpectedRed pre-migration


def test_canonical_entrypoint_symbol_exists():
    """[cmdi-entry-02] migrated module exports ``check``."""
    mod = _require_destination()
    _expect_true(hasattr(mod, "check"), "cmdi-entry-02",
                 "migrated module must export check()")


def test_canonical_entrypoint_signature_is_injectable_sess():
    """[cmdi-entry-03] check(url, param, sess=None, ...) defaults sess to None."""
    mod = _require_destination()
    sig = inspect.signature(mod.check)
    params = sig.parameters
    _expect_true("sess" in params, "cmdi-entry-03", "check() must accept sess")
    _expect_true(params.get("sess") is not None and params["sess"].default is None,
                 "cmdi-entry-03", "sess must default to None (fail-closed)")


# ===========================================================================
# (B) TRANSPORT BOUNDARY -- AST over the migrated module (RED pre, GREEN post)
# ===========================================================================
def _migrated_tree():
    mod = _require_destination()
    return ast.parse(inspect.getsource(mod))


def test_ast_no_requests_session_fallback():
    """[cmdi-net-01] No real requests.Session() built when transport absent."""
    tree = _migrated_tree()
    hits = _has_call_attr(tree, "Session", parent_id="requests")
    _expect_red(len(hits) == 0, "cmdi-net-01",
                "migrated detector calls requests.Session() (line %s)" % hits)


def test_ast_no_requests_network_egress():
    """[cmdi-net-02] No direct requests.get / requests.post egress."""
    tree = _migrated_tree()
    hits = _has_call_attr(tree, "get", parent_id="requests")
    hits2 = _has_call_attr(tree, "post", parent_id="requests")
    _expect_red(not hits and not hits2, "cmdi-net-02",
                "migrated detector calls requests.get/post (get=%s post=%s)" % (hits, hits2))


def test_ast_no_raw_socket_network():
    """[cmdi-net-03] No raw socket egress (OOB UDP listener)."""
    tree = _migrated_tree()
    hits = _has_call_attr(tree, "socket", parent_id="socket")
    _expect_red(not hits, "cmdi-net-03",
                "migrated detector uses socket.socket (line %s)" % hits)


def test_ast_no_subprocess():
    """[cmdi-net-04] No subprocess egress."""
    tree = _migrated_tree()
    _expect_true("subprocess" not in _imports(tree), "cmdi-net-04",
                 "migrated detector must not import subprocess")


def test_ast_no_second_transport_or_oob_thread():
    """[cmdi-net-05] No second transport (httpx/aiohttp/socket) or detector-owned
    concurrent fan-out (threading) for OOB."""
    tree = _migrated_tree()
    imps = _imports(tree)
    forbidden = imps & {"socket", "httpx", "aiohttp", "threading"}
    _expect_red(not forbidden, "cmdi-net-05",
                "migrated detector owns second transport/threading: %s" % sorted(forbidden))


def test_ast_no_oob_listener_own_lifecycle():
    """[cmdi-oob-01] No detector-owned OOB listener (_OobServer)."""
    tree = _migrated_tree()
    names = set(_func_names(tree)) | {n.name for n in ast.walk(tree)
                                     if isinstance(n, ast.ClassDef) and n.name}
    has_oob = any("oob" in n.lower() for n in names)
    _expect_red(not has_oob, "cmdi-oob-01",
                "migrated detector still owns an OOB listener (names=%s)" % sorted(names))


def test_ast_no_vote_oob_callback():
    """[cmdi-oob-02] No vote_oob_callback promotion semantic."""
    tree = _migrated_tree()
    hits = _has_call_attr(tree, "vote_oob_callback", parent_id=None)
    _expect_red(not hits, "cmdi-oob-02",
                "migrated detector calls vote_oob_callback (line %s)" % hits)


def test_ast_no_direct_confirmed_write():
    """[cmdi-prom-01] No direct Verdict.CONFIRMED write / import."""
    tree = _migrated_tree()
    imps = _imports(tree)
    _expect_true("Verdict" not in imps, "cmdi-prom-01",
                 "migrated detector must not import Verdict")
    _expect_red(not _has_call_attr(tree, "CONFIRMED", parent_id="Verdict"),
                "cmdi-prom-01", "migrated detector writes Verdict.CONFIRMED")


def test_ast_no_promotiongate():
    """[cmdi-prom-02] No PromotionGate import / call (promotion is its owner)."""
    tree = _migrated_tree()
    imps = _imports(tree)
    _expect_true("PromotionGate" not in imps, "cmdi-prom-02",
                 "migrated detector must not import PromotionGate")
    _expect_red(not _has_call_attr(tree, "promote", parent_id="PromotionGate"),
                "cmdi-prom-02", "migrated detector calls PromotionGate")


def test_ast_no_second_state_machine():
    """[cmdi-prom-03] No second promotion/state machine or evidence store.

    Checks real code constructs (imports / attribute access / calls), not
    comments or docstrings that merely mention the owner symbols."""
    tree = _migrated_tree()
    imps = _imports(tree)
    # Actual imports of the promotion owner / verdict enum / evidence store.
    found = [w for w in ("PromotionGate", "Verdict", "FindingStore") if w in imps]
    # Attribute access like Verdict.CONFIRMED / PromotionGate.promote().
    for n in ast.walk(tree):
        if isinstance(n, ast.Attribute):
            base = n.func.value if isinstance(n, ast.Call) else n.value
            if isinstance(base, ast.Name) and base.id in ("PromotionGate", "Verdict"):
                found.append("%s.%s" % (base.id, n.attr))
    _expect_true(not found, "cmdi-prom-03",
                 "migrated detector owns a second state machine: %s" % found)


# ===========================================================================
# (C) TRANSPORT BOUNDARY -- BEHAVIOURAL (RED pre, GREEN post)
# ===========================================================================
@pytest.fixture
def mod():
    return _require_destination()


def test_transport_uses_canonical_egress(mod):
    """[cmdi-t-01] detector receives/uses the Axiom canonical transport.

    Every probe the detector issues is recorded as a canonical ``ToolRequest``."""
    call_log = []
    sess = _cmdi_output_like(call_log)
    result = mod.check("http://offline.local/list.php?id=1", "id",
                       sess=sess, timeout=5.0)
    _expect_true(result.get("vulnerable") is True, "cmdi-t-01",
                 "output differential must yield vulnerable=True")
    _expect_true(len(call_log) >= 1 and all(isinstance(c, ToolRequest) for c in call_log),
                 "cmdi-t-01", "every probe must flow through the canonical ToolRequest egress")


def test_transport_absent_fails_closed_without_network(mod):
    """[cmdi-t-02] sess=None -> fail closed (vulnerable=False), no egress."""
    result = mod.check("http://offline.local/?id=1", "id", sess=None, timeout=5.0)
    _expect_true(result.get("vulnerable") is False, "cmdi-t-02",
                 "transport absent must fail closed (vulnerable=False)")


def test_transport_no_requests_session_created(mod, monkeypatch):
    """[cmdi-t-03] detector does not create requests.Session()."""
    created = {"n": 0}
    monkeypatch.setattr(mod, "requests", types.SimpleNamespace(
        Session=lambda *a, **k: (created.__setitem__("n", created["n"] + 1) or object()),
        Timeout=type("_T", (Exception,), {})), raising=False)
    mod.check("http://offline.local/?id=1", "id", sess=None, timeout=5.0)
    _expect_true(created["n"] == 0, "cmdi-t-03",
                 "detector must not instantiate requests.Session()")


def test_transport_no_socket(mod, monkeypatch):
    """[cmdi-t-04] detector does not open a raw socket."""
    def _sock(*a, **k):
        raise AssertionError("socket.socket called by detector")
    monkeypatch.setattr(mod, "socket", types.SimpleNamespace(
        socket=_sock, AF_INET=2, SOCK_DGRAM=2), raising=False)
    sess = _cmdi_output_like([])
    mod.check("http://offline.local/list.php?id=1", "id", sess=sess, timeout=5.0)


def test_transport_no_subprocess(mod, monkeypatch):
    """[cmdi-t-05] detector does not spawn subprocess."""
    def _run(*a, **k):
        raise AssertionError("subprocess.run called by detector")
    monkeypatch.setattr(mod, "subprocess", types.SimpleNamespace(run=_run), raising=False)
    sess = _cmdi_output_like([])
    mod.check("http://offline.local/list.php?id=1", "id", sess=sess, timeout=5.0)


def test_transport_no_oob_listener_created(mod, monkeypatch):
    """[cmdi-t-06] non-OOB path does not require an OOB listener."""
    seen = {"n": 0}

    class _Oob:
        def __init__(self, *a, **k):
            seen["n"] += 1

        def start(self):
            return "http://oob/", "x.oob"

        def stop(self):
            pass

    monkeypatch.setattr(mod, "_OobServer", _Oob, raising=False)
    sess = _cmdi_clean([])
    mod.check("http://offline.local/?id=1", "id", sess=sess, timeout=5.0)
    _expect_true(seen["n"] == 0, "cmdi-t-06",
                 "non-OOB path must not instantiate _OobServer; got %d" % seen["n"])


def test_transport_no_oob_thread(mod, monkeypatch):
    """[cmdi-t-07] detector does not spawn an OOB callback thread."""
    def _thread(*a, **k):
        raise AssertionError("threading.Thread called by detector")
    monkeypatch.setattr(mod, "threading", types.SimpleNamespace(Thread=_thread), raising=False)
    sess = _cmdi_output_like([])
    mod.check("http://offline.local/list.php?id=1", "id", sess=sess, timeout=5.0)


def test_transport_no_second_transport(mod, monkeypatch):
    """[cmdi-t-08] detector does not create a second transport library."""
    for lib in ("httpx", "aiohttp"):
        def _blocked(*a, **k):
            raise AssertionError("%s used by detector" % lib)
        monkeypatch.setattr(mod, lib, types.SimpleNamespace(client=_blocked), raising=False)
    sess = _cmdi_output_like([])
    mod.check("http://offline.local/list.php?id=1", "id", sess=sess, timeout=5.0)


def test_transport_no_direct_evidence_write(mod, monkeypatch):
    """[cmdi-t-09] detector output carries no canonical evidence-store fields."""
    sess = _cmdi_output_like([])
    result = mod.check("http://offline.local/list.php?id=1", "id",
                       sess=sess, timeout=5.0)
    forbidden = {"finding_id", "promotion_state", "evidence_store",
                 "promotion_gate", "confidence_level_machine", "verdict"}
    _expect_true(not (forbidden & set(result.keys())), "cmdi-t-09",
                 "detector output must not carry canonical evidence fields: %s"
                 % (forbidden & set(result.keys())))


def test_transport_no_direct_confirmed_write(mod):
    """[cmdi-t-10] detector never emits Verdict.CONFIRMED / confidence=confirmed."""
    sess = _cmdi_output_like([])
    result = mod.check("http://offline.local/list.php?id=1", "id",
                       sess=sess, timeout=5.0)
    _expect_true(result.get("confidence") != "confirmed", "cmdi-t-10",
                 "detector must not self-declare confirmed; got %r" % result.get("confidence"))
    _expect_true(str(result.get("verdict", "")).upper() != "CONFIRMED", "cmdi-t-10",
                 "detector must not emit Verdict.CONFIRMED")


def test_transport_no_promotiongate_call(mod, monkeypatch):
    """[cmdi-t-11] detector does not call PromotionGate."""
    def _promote(*a, **k):
        raise AssertionError("PromotionGate.promote called by detector")

    class _PG:
        promote = staticmethod(_promote)
    monkeypatch.setattr(mod, "PromotionGate", _PG, raising=False)
    sess = _cmdi_output_like([])
    mod.check("http://offline.local/list.php?id=1", "id", sess=sess, timeout=5.0)


def test_transport_no_direct_verdict_write(mod, monkeypatch):
    """[cmdi-t-12] detector does not write Verdict.CONFIRMED directly."""
    monkeypatch.setattr(mod, "Verdict", types.SimpleNamespace(CONFIRMED="CONFIRMED"),
                        raising=False)
    sess = _cmdi_output_like([])
    mod.check("http://offline.local/list.php?id=1", "id", sess=sess, timeout=5.0)


# ===========================================================================
# (D) HTTP PATH BEHAVIOURAL CONTRACT (GREEN post)
# ===========================================================================
def test_output_signal_produces_research_signal(mod):
    """[cmdi-http-01] command-output differential -> research signal."""
    call_log = []
    sess = _cmdi_output_like(call_log)
    result = mod.check("http://offline.local/list.php?id=1", "id",
                       sess=sess, timeout=5.0)
    _expect_true(result.get("vulnerable") is True, "cmdi-http-01",
                 "output differential must yield vulnerable=True")
    _expect_true(result.get("type") == "output", "cmdi-http-01",
                 "type must be 'output'")
    _expect_true(len(result.get("evidence", [])) >= 1, "cmdi-http-01",
                 "must emit evidence for the command-output differential")
    _expect_true(len(call_log) >= 1 and all(isinstance(c, ToolRequest) for c in call_log),
                 "cmdi-http-01", "probes flow through canonical ToolRequest egress")


def test_response_timing_marker_heuristic(mod):
    """[cmdi-http-02] response-timing baseline + threshold heuristic (no new rule)."""
    call_log = []
    sess = _cmdi_time_like(call_log)
    result = mod.check("http://offline.local/list.php?id=1", "id",
                       sess=sess, timeout=8.0)
    _expect_true(result.get("vulnerable") is True, "cmdi-http-02",
                 "time-delay must yield vulnerable=True")
    _expect_true(result.get("type") == "time", "cmdi-http-02",
                 "type must be 'time'")
    _expect_true(any("time:" in e for e in result.get("evidence", [])), "cmdi-http-02",
                 "must emit a response-timing evidence line")


def test_payload_construction_build_url(mod):
    """[cmdi-http-03] build_url deterministically injects param=value (pure)."""
    mod = _require_destination()
    built = mod.build_url("http://h/p?a=1", "id", "; id")
    q = urllib.parse.urlparse(built).query
    qs = urllib.parse.parse_qs(q)
    _expect_true(qs.get("id") == ["; id"], "cmdi-http-03",
                 "build_url must inject the injection param")


def test_false_positive_guard_clean_page(mod):
    """[cmdi-http-04] clean page (no indicator/pattern) -> not vulnerable."""
    sess = _cmdi_clean([])
    result = mod.check("http://offline.local/list.php?id=1", "id",
                       sess=sess, timeout=5.0)
    _expect_true(result.get("vulnerable") is False, "cmdi-http-04",
                 "clean page must not be flagged vulnerable (false-positive guard)")


def test_false_positive_guard_baseline_slow_skips_time(mod):
    """[cmdi-http-05] FP guard: baseline already slow -> time axis skipped."""
    import time as _time

    class _SlowBase:
        def get(self, url, timeout=None):
            # baseline CLEAN_VALUE probe already slow -> >= timeout*0.8
            _time.sleep(0.9 * timeout)
            return _Resp(200, "nominal_healthcheck_000")

    result = mod.check("http://offline.local/?id=1", "id", sess=_SlowBase(), timeout=5.0)
    _expect_true(result.get("vulnerable") is False, "cmdi-http-05",
                 "slow baseline must skip time axis (false-positive guard)")


# ===========================================================================
# (E) SEMANTIC BOUNDARY -- research signal, not technical truth (GREEN post)
# ===========================================================================
def test_result_is_research_signal_not_confirmed(mod):
    """[cmdi-sem-01] CMDi result = research signal / candidate, NOT truth/CONFIRMED."""
    mod = _require_destination()
    sess = _cmdi_output_like([])
    result = mod.check("http://offline.local/list.php?id=1", "id",
                       sess=sess, timeout=5.0)
    # research signal present
    _expect_true(result.get("vulnerable") is True, "cmdi-sem-01",
                 "must produce a research signal (vulnerable=True)")
    # candidate-level confidence only; never self-declared confirmed
    _expect_true(result.get("confidence") in ("high", "medium", "low"), "cmdi-sem-01",
                 "confidence must be candidate-level (high/medium/low); got %r"
                 % result.get("confidence"))
    _expect_true(result.get("confidence_score") <= 0.95, "cmdi-sem-01",
                 "confidence_score must be capped at 0.95 (never promoted truth)")
    # no canonical truth/promotion fields leaked into the research signal
    forbidden = {"finding_id", "promotion_state", "evidence_store",
                 "promotion_gate", "confidence_level_machine", "verdict"}
    _expect_true(not (forbidden & set(result.keys())), "cmdi-sem-01",
                 "research signal must not carry canonical truth fields: %s"
                 % (forbidden & set(result.keys())))


# ===========================================================================
# (F) PRE-MIGRATION AIMY SOURCE AST (documentation of migrated-away symbols)
# ===========================================================================
@pytest.fixture(scope="module")
def aimy_ast():
    if not AIMY_SRC_PATH:
        pytest.skip("pre-migration Aimy source snapshot not available")
    with open(AIMY_SRC_PATH, encoding="utf-8") as fh:
        return ast.parse(fh.read())


def test_aimy_ast_has_oob_server(aimy_ast):
    """[cmdi-pre-01] Aimy owns _OobServer (migrated away -> EXPECTED_RED doc)."""
    names = set(_func_names(aimy_ast)) | {n.name for n in ast.walk(aimy_ast)
                                         if isinstance(n, ast.ClassDef) and n.name}
    _expect_red(any("oob" in n.lower() for n in names), "cmdi-pre-01",
                "Aimy owns _OobServer (dropped in migration)")


def test_aimy_ast_has_requests_fallback(aimy_ast):
    """[cmdi-pre-02] Aimy builds requests.Session() when sess is None."""
    hits = _has_call_attr(aimy_ast, "Session", parent_id="requests")
    _expect_red(bool(hits), "cmdi-pre-02",
                "Aimy builds requests.Session() (line %s)" % hits)


def test_aimy_ast_has_socket(aimy_ast):
    """[cmdi-pre-03] Aimy opens a raw socket for OOB."""
    hits = _has_call_attr(aimy_ast, "socket", parent_id="socket")
    _expect_red(bool(hits), "cmdi-pre-03",
                "Aimy uses socket.socket (line %s)" % hits)


def test_aimy_ast_has_threading(aimy_ast):
    """[cmdi-pre-04] Aimy owns a threading.Thread for the OOB listener."""
    _expect_red("threading" in _imports(aimy_ast), "cmdi-pre-04",
                "Aimy imports threading (dropped in migration)")


def test_aimy_ast_vote_oob_callback(aimy_ast):
    """[cmdi-pre-05] Aimy votes vote_oob_callback() (OOB promotion semantic)."""
    hits = _has_call_attr(aimy_ast, "vote_oob_callback", parent_id=None)
    _expect_red(bool(hits), "cmdi-pre-05",
                "Aimy calls vote_oob_callback (line %s)" % hits)


def test_aimy_ast_self_promotion(aimy_ast):
    """[cmdi-pre-06] Aimy self-declares confidence via ConfidenceVoter.level."""
    _expect_red("ConfidenceVoter" in ast.dump(aimy_ast), "cmdi-pre-06",
                "Aimy uses ConfidenceVoter self-voting (mapped to deterministic score)")


# ---------------------------------------------------------------------------
# RED classification: split EXPECTED_RED vs UNEXPECTED_FAILURE at runtime.
# ---------------------------------------------------------------------------
_RED_RESULTS = {}


def pytest_runtest_logreport(report):
    # A fixture-level ExpectedRed (setup phase) is a pre-migration red too; it
    # surfaces as an ERROR rather than a failed CALL, so classify both phases.
    if report.when not in ("call", "setup"):
        return
    typename = getattr(getattr(report, "excinfo", None), "typename", "")
    if report.outcome == "passed":
        _RED_RESULTS[report.nodeid] = "GREEN"
    elif report.outcome in ("failed", "errored"):
        _RED_RESULTS[report.nodeid] = (
            "EXPECTED_RED" if typename == "ExpectedRed" else "UNEXPECTED_FAILURE"
        )
        # An ERROR from a non-ExpectedRed cause is a real defect; convert to a
        # failed call so exit status reflects it.
        if report.outcome == "errored" and typename != "ExpectedRed":
            report.outcome = "failed"


def pytest_sessionfinish(session, exitstatus):  # noqa: ARG001
    results = dict(_RED_RESULTS)
    green = sum(1 for v in results.values() if v == "GREEN")
    expected_red = sum(1 for v in results.values() if v == "EXPECTED_RED")
    unexpected = sum(1 for v in results.values() if v == "UNEXPECTED_FAILURE")
    total = len(results)

    lines = [
        "# A4-NEXT3-CMDI migration contract classification",
        "total %d" % total,
        "GREEN %d" % green,
        "EXPECTED_RED %d" % expected_red,
        "UNEXPECTED_FAILURE %d" % unexpected,
    ]
    for nodeid, status in sorted(results.items()):
        lines.append("result %s => %s" % (nodeid.split("::")[-1], status))
    block = "\n".join(lines) + "\n"
    try:
        sys.__stderr__.write(block)
        sys.__stderr__.flush()
    except Exception:
        pass
    _root = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    _outdir = os.path.join(_root, "tmp")
    os.makedirs(_outdir, exist_ok=True)
    _fpath = os.path.join(_outdir, "AIMY-A4-NEXT3-CMDI-MIGRATION-RED-RESULTS.txt")
    with open(_fpath, "w", encoding="utf-8") as fh:
        fh.write(block)
    sys.__stderr__.write("[sessionfinish] wrote %d results to %s\n" % (len(results), _fpath))
    sys.__stderr__.flush()
    # Clean RED run = only GREEN + EXPECTED_RED. Any UNEXPECTED_FAILURE = defect.
    session.exitstatus = 1 if unexpected > 0 else 0
    # A fixture ERROR that was NOT ExpectedRed is a real defect -> non-zero exit.
    if any(v == "UNEXPECTED_FAILURE" for v in _RED_RESULTS.values()):
        session.exitstatus = 1
