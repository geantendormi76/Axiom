# -*- coding: utf-8 -*-
"""
A4-BATCH18: Aimy NoSQLi Detector -> Axiom canonical HttpTransport

Atomic migration-contract test. Verifies the production migration of the Aimy
``tools.nosqli_detector.check`` into ``axiom.oracle.detectors.nosqli_detector``.

Scope (this atomic step only)
-----------------------------
Migrated capability (GREEN destination):
  * boolean / time / json / regex axis NoSQLi detection (pure logic)
  * URL / payload construction (``build_url``, frozen payload catalog)
  * ReDoS timing oracle via ``$regex`` (pure logic)
  * egress strictly through the injected canonical ``HttpTransport`` (->
    ToolRequest -> CurlToolAdapter)

Explicitly EXCLUDED (A4 unified boundary):
  * OOB correlation / self-promotion (``confidence -> confirmed`` shortcut)
  * any second transport / direct evidence write / ``PromotionGate`` usage
  * ``requests.Session()`` fallback / raw socket / subprocess / threading fan-out

OFFLINE GUARANTEE
-----------------
No real network egress. Every injected transport is an in-memory harness shaped
like the canonical ``HttpTransport`` response path (records ``ToolRequest``).

RED -> GREEN FLOW
-----------------
Pre-migration the canonical destination ``axiom.oracle.detectors.nosqli_detector``
does not exist -> destination clauses raise ``ExpectedRed``. After the production
migration they flip GREEN. A clean RED run exits 0 (only GREEN + EXPECTED_RED);
any UNEXPECTED_FAILURE exits 1.
"""
from __future__ import annotations

import os
import sys
import time as _time
import urllib.parse

import pytest

# Import an already-migrated canonical detector FIRST to fully initialize the
# axiom package graph and avoid the transport<->curl_adapter<->brain circular
# import at collection.
from axiom.oracle.detectors.sql_injection import check as _sql_check_ref  # noqa: F401

import ast
import inspect
import types

from _detector_migration_common import (  # noqa: F401
    ExpectedRed, _expect_true, _expect_red, _require_destination,
    _Resp, _FakeCanonicalSess, _imports, _has_call_attr, _func_names, _class_names,
    _migrated_tree,
)
from axiom.tools.contracts import ToolRequest  # noqa: F401

MODULE = "axiom.oracle.detectors.nosqli_detector"
PINNED_SHA256 = "0000000000000000000000000000000000000000000000000000000000000000"
AIMY_SRC_PATH = "/tmp/aimy-ext/tools/nosqli_detector.py"
AIMY_CANDIDATES = [os.environ.get("AIMY_NOSQLI_SRC"), AIMY_SRC_PATH]


def _resolve_aimy_src():
    for c in AIMY_CANDIDATES:
        if c and os.path.exists(c):
            return c
    return None


AIMY_SRC = _resolve_aimy_src()

# Clauses expected to fail pre-migration (flip GREEN post-migration).
RED_TESTS = {
    "test_canonical_destination_module_exists",
    "test_canonical_entrypoint_symbol_exists",
    "test_canonical_entrypoint_signature_is_injectable_sess",
    "test_ast_no_requests_session_fallback",
    "test_ast_no_requests_network_egress",
    "test_ast_no_raw_socket_network",
    "test_ast_no_subprocess",
    "test_ast_no_second_transport_or_oob_thread",
    "test_ast_no_direct_confirmed_write",
    "test_ast_no_promotiongate",
    "test_ast_no_second_state_machine",
    "test_transport_absent_fails_closed_without_network",
}

# ---------------------------------------------------------------------------
# Offline canonical targets.
# ---------------------------------------------------------------------------
BASELINE = "nominal_healthcheck_000"
USER_DATA = ("Welcome back, admin. Your account id is 12345678901234567890 "
             "and your role is superuser with full access to all resources.")


def _nosqli_output_like(call_log):
    """Boolean-axis target: reflects user data for boolean-injection payloads."""

    def _target(method, url, kwargs):
        q = urllib.parse.parse_qs(urllib.parse.urlparse(url).query)
        param = "id"
        for k in q:
            param = k
            break
        pl = urllib.parse.unquote(q.get(param, [""])[0])
        markers = ("'", '"', "OR", "AND", "--", "1=1", "1=2", "sleep(", "waitfor")
        if any(m in pl for m in markers):
            return _Resp(200, USER_DATA)
        return _Resp(200, BASELINE)

    return _FakeCanonicalSess(call_log, _target)


def _nosqli_json_like(call_log):
    """JSON-axis target: reflects data for Mongo-operator JSON bodies."""

    def _target(method, url, kwargs):
        body = kwargs.get("json")
        blob = repr(body)
        ops = ("$gt", "$ne", "$where", "$regex", "$gte", "$lt", "$exists")
        if any(op in blob for op in ops):
            return _Resp(200, USER_DATA)
        return _Resp(200, BASELINE)

    return _FakeCanonicalSess(call_log, _target)


def _nosqli_time_like(call_log):
    """Time-axis target: delays on sleep/where payloads."""

    def _target(method, url, kwargs):
        q = urllib.parse.parse_qs(urllib.parse.urlparse(url).query)
        pl = urllib.parse.unquote(list(q.values())[0][0]) if q else ""
        if "leep" in pl or "where" in pl or "waitfor" in pl:
            _time.sleep(3.0)
        return _Resp(200, BASELINE)

    return _FakeCanonicalSess(call_log, _target)


def _nosqli_clean(call_log):
    """Never reflects any injection signal."""

    def _target(method, url, kwargs):
        return _Resp(200, BASELINE)

    return _FakeCanonicalSess(call_log, _target)


def _require():
    return _require_destination(MODULE)


def _tree():
    return _migrated_tree(_require)


# ===========================================================================
# (A) CANONICAL DESTINATION EXISTENCE / ENTRY CONTRACT
# ===========================================================================
def test_canonical_destination_module_exists():
    """[nosqli-entry-01] migrated detector lives at
    ``axiom.oracle.detectors.nosqli_detector``."""
    _require()


def test_canonical_entrypoint_symbol_exists():
    """[nosqli-entry-02] migrated module exports ``check``."""
    mod = _require()
    _expect_true(hasattr(mod, "check"), "nosqli-entry-02",
                 "migrated module must export check()")


def test_canonical_entrypoint_signature_is_injectable_sess():
    """[nosqli-entry-03] check(url, param, sess=None, ...) defaults sess to None."""
    mod = _require()
    sig = inspect.signature(mod.check)
    params = sig.parameters
    _expect_true("sess" in params, "nosqli-entry-03", "check() must accept sess")
    _expect_true(params.get("sess") is not None and params["sess"].default is None,
                 "nosqli-entry-03", "sess must default to None (fail-closed)")


# ===========================================================================
# (B) TRANSPORT BOUNDARY -- AST
# ===========================================================================
def test_ast_no_requests_session_fallback():
    """[nosqli-net-01] No real requests.Session() built when transport absent."""
    tree = _tree()
    hits = _has_call_attr(tree, "Session", parent_id="requests")
    _expect_red(len(hits) == 0, "nosqli-net-01",
                "migrated detector calls requests.Session() (line %s)" % hits)


def test_ast_no_requests_network_egress():
    """[nosqli-net-02] No direct requests.get / requests.post egress."""
    tree = _tree()
    hits = _has_call_attr(tree, "get", parent_id="requests")
    hits2 = _has_call_attr(tree, "post", parent_id="requests")
    _expect_red(not hits and not hits2, "nosqli-net-02",
                "migrated detector calls requests.get/post (get=%s post=%s)" % (hits, hits2))


def test_ast_no_raw_socket_network():
    """[nosqli-net-03] No raw socket egress."""
    tree = _tree()
    hits = _has_call_attr(tree, "socket", parent_id="socket")
    _expect_red(not hits, "nosqli-net-03",
                "migrated detector uses socket.socket (line %s)" % hits)


def test_ast_no_subprocess():
    """[nosqli-net-04] No subprocess egress."""
    tree = _tree()
    _expect_true("subprocess" not in _imports(tree), "nosqli-net-04",
                 "migrated detector must not import subprocess")


def test_ast_no_second_transport_or_oob_thread():
    """[nosqli-net-05] No second transport (httpx/aiohttp/socket) or threading."""
    tree = _tree()
    imps = _imports(tree)
    forbidden = imps & {"socket", "httpx", "aiohttp", "threading"}
    _expect_red(not forbidden, "nosqli-net-05",
                "migrated detector owns second transport/threading: %s" % sorted(forbidden))


def test_ast_no_direct_confirmed_write():
    """[nosqli-prom-01] No direct Verdict.CONFIRMED write / import."""
    tree = _tree()
    imps = _imports(tree)
    _expect_true("Verdict" not in imps, "nosqli-prom-01",
                 "migrated detector must not import Verdict")
    _expect_red(not _has_call_attr(tree, "CONFIRMED", parent_id="Verdict"),
                "nosqli-prom-01", "migrated detector writes Verdict.CONFIRMED")


def test_ast_no_promotiongate():
    """[nosqli-prom-02] No PromotionGate import / call."""
    tree = _tree()
    imps = _imports(tree)
    _expect_true("PromotionGate" not in imps, "nosqli-prom-02",
                 "migrated detector must not import PromotionGate")
    _expect_red(not _has_call_attr(tree, "promote", parent_id="PromotionGate"),
                "nosqli-prom-02", "migrated detector calls PromotionGate")


def test_ast_no_second_state_machine():
    """[nosqli-prom-03] No second promotion/state machine / evidence store."""
    tree = _tree()
    imps = _imports(tree)
    found = [w for w in ("PromotionGate", "Verdict", "FindingStore") if w in imps]
    for n in ast.walk(tree):
        if isinstance(n, ast.Attribute):
            base = n.func.value if isinstance(n, ast.Call) else n.value
            if isinstance(base, ast.Name) and base.id in ("PromotionGate", "Verdict"):
                found.append("%s.%s" % (base.id, n.attr))
    _expect_true(not found, "nosqli-prom-03",
                 "migrated detector owns a second state machine: %s" % found)


# ===========================================================================
# (C) TRANSPORT BOUNDARY -- BEHAVIOURAL
# ===========================================================================
@pytest.fixture
def mod():
    return _require()


def test_transport_uses_canonical_egress(mod):
    """[nosqli-t-01] boolean-axis differential -> vulnerable=True via ToolRequest."""
    call_log = []
    sess = _nosqli_output_like(call_log)
    result = mod.check("http://offline.local/api?user=admin", "user",
                       sess=sess, timeout=5.0)
    _expect_true(result.get("vulnerable") is True, "nosqli-t-01",
                 "boolean differential must yield vulnerable=True")
    _expect_true(len(call_log) >= 1 and all(isinstance(c, ToolRequest) for c in call_log),
                 "nosqli-t-01", "every probe must flow through canonical ToolRequest egress")


def test_transport_absent_fails_closed_without_network(mod):
    """[nosqli-t-02] sess=None -> fail closed (vulnerable=False), no egress."""
    result = mod.check("http://offline.local/?user=admin", "user",
                       sess=None, timeout=5.0)
    _expect_true(result.get("vulnerable") is False, "nosqli-t-02",
                 "transport absent must fail closed (vulnerable=False)")


def test_transport_no_requests_session_created(mod, monkeypatch):
    """[nosqli-t-03] detector does not create requests.Session()."""
    created = {"n": 0}
    monkeypatch.setattr(mod, "requests", types.SimpleNamespace(
        Session=lambda *a, **k: (created.__setitem__("n", created["n"] + 1) or object()),
        Timeout=type("_T", (Exception,), {})), raising=False)
    mod.check("http://offline.local/?user=admin", "user", sess=None, timeout=5.0)
    _expect_true(created["n"] == 0, "nosqli-t-03",
                 "detector must not instantiate requests.Session()")


def test_transport_no_socket(mod, monkeypatch):
    """[nosqli-t-04] detector does not open a raw socket."""
    def _sock(*a, **k):
        raise AssertionError("socket.socket called by detector")
    monkeypatch.setattr(mod, "socket", types.SimpleNamespace(
        socket=_sock, AF_INET=2, SOCK_DGRAM=2), raising=False)
    sess = _nosqli_output_like([])
    mod.check("http://offline.local/api?user=admin", "user", sess=sess, timeout=5.0)


def test_transport_no_subprocess(mod, monkeypatch):
    """[nosqli-t-05] detector does not spawn subprocess."""
    def _run(*a, **k):
        raise AssertionError("subprocess.run called by detector")
    monkeypatch.setattr(mod, "subprocess", types.SimpleNamespace(run=_run), raising=False)
    sess = _nosqli_output_like([])
    mod.check("http://offline.local/api?user=admin", "user", sess=sess, timeout=5.0)


def test_transport_no_second_transport(mod, monkeypatch):
    """[nosqli-t-06] detector does not create a second transport library."""
    for lib in ("httpx", "aiohttp"):
        def _blocked(*a, **k):
            raise AssertionError("%s used by detector" % lib)
        monkeypatch.setattr(mod, lib, types.SimpleNamespace(client=_blocked), raising=False)
    sess = _nosqli_output_like([])
    mod.check("http://offline.local/api?user=admin", "user", sess=sess, timeout=5.0)


def test_transport_no_direct_evidence_write(mod):
    """[nosqli-t-07] detector output carries no canonical evidence-store fields."""
    sess = _nosqli_output_like([])
    result = mod.check("http://offline.local/api?user=admin", "user",
                       sess=sess, timeout=5.0)
    forbidden = {"finding_id", "promotion_state", "evidence_store",
                 "promotion_gate", "confidence_level_machine", "verdict"}
    _expect_true(not (forbidden & set(result.keys())), "nosqli-t-07",
                 "detector output must not carry canonical evidence fields: %s"
                 % (forbidden & set(result.keys())))


def test_transport_no_direct_confirmed_write(mod):
    """[nosqli-t-08] detector never emits Verdict.CONFIRMED / confidence=confirmed."""
    sess = _nosqli_output_like([])
    result = mod.check("http://offline.local/api?user=admin", "user",
                       sess=sess, timeout=5.0)
    _expect_true(result.get("confidence") != "confirmed", "nosqli-t-08",
                 "detector must not self-declare confirmed; got %r"
                 % result.get("confidence"))
    _expect_true(str(result.get("verdict", "")).upper() != "CONFIRMED", "nosqli-t-08",
                 "detector must not emit Verdict.CONFIRMED")


def test_transport_no_promotiongate_call(mod, monkeypatch):
    """[nosqli-t-09] detector does not call PromotionGate."""
    def _promote(*a, **k):
        raise AssertionError("PromotionGate.promote called by detector")

    class _PG:
        promote = staticmethod(_promote)
    monkeypatch.setattr(mod, "PromotionGate", _PG, raising=False)
    sess = _nosqli_output_like([])
    mod.check("http://offline.local/api?user=admin", "user", sess=sess, timeout=5.0)


def test_transport_no_direct_verdict_write(mod, monkeypatch):
    """[nosqli-t-10] detector does not write Verdict.CONFIRMED directly."""
    monkeypatch.setattr(mod, "Verdict", types.SimpleNamespace(CONFIRMED="CONFIRMED"),
                        raising=False)
    sess = _nosqli_output_like([])
    mod.check("http://offline.local/api?user=admin", "user", sess=sess, timeout=5.0)


# ===========================================================================
# (D) HTTP PATH BEHAVIOURAL CONTRACT
# ===========================================================================
def test_json_axis_signal_produces_research_signal(mod):
    """[nosqli-http-01] json-axis Mongo-operator -> vulnerable=True."""
    call_log = []
    sess = _nosqli_json_like(call_log)
    result = mod.check("http://offline.local/login", "user",
                       sess=sess, timeout=5.0)
    _expect_true(result.get("vulnerable") is True, "nosqli-http-01",
                 "json-axis must yield vulnerable=True")
    _expect_true(result.get("type") == "json", "nosqli-http-01",
                 "type must be 'json'")
    _expect_true(len(result.get("evidence", [])) >= 1, "nosqli-http-01",
                 "must emit evidence for the json-axis signal")
    _expect_true(len(call_log) >= 1 and all(isinstance(c, ToolRequest) for c in call_log),
                 "nosqli-http-01", "probes flow through canonical ToolRequest egress")


def test_payload_construction_build_url(mod):
    """[nosqli-http-02] build_url deterministically injects param=value (pure)."""
    mod = _require()
    built = mod.build_url("http://h/p?a=1", "user", "' OR 1=1--")
    q = urllib.parse.urlparse(built).query
    qs = urllib.parse.parse_qs(q)
    _expect_true(qs.get("user") == ["' OR 1=1--"], "nosqli-http-02",
                 "build_url must inject the injection param")


def test_false_positive_guard_clean_page(mod):
    """[nosqli-http-03] clean page (no injection signal) -> not vulnerable."""
    sess = _nosqli_clean([])
    result = mod.check("http://offline.local/api?user=admin", "user",
                       sess=sess, timeout=5.0)
    _expect_true(result.get("vulnerable") is False, "nosqli-http-03",
                 "clean page must not be flagged vulnerable (false-positive guard)")


# ===========================================================================
# (E) SEMANTIC BOUNDARY -- research signal, not technical truth
# ===========================================================================
def test_result_is_research_signal_not_confirmed(mod):
    """[nosqli-sem-01] result = research signal / candidate, NOT truth/CONFIRMED."""
    mod = _require()
    sess = _nosqli_output_like([])
    result = mod.check("http://offline.local/api?user=admin", "user",
                       sess=sess, timeout=5.0)
    _expect_true(result.get("vulnerable") is True, "nosqli-sem-01",
                 "must produce a research signal (vulnerable=True)")
    _expect_true(result.get("confidence") in ("high", "medium", "low"), "nosqli-sem-01",
                 "confidence must be candidate-level (high/medium/low); got %r"
                 % result.get("confidence"))
    _expect_true(result.get("confidence_score") <= 0.95, "nosqli-sem-01",
                 "confidence_score must be capped at 0.95 (never promoted truth)")
    forbidden = {"finding_id", "promotion_state", "evidence_store",
                 "promotion_gate", "confidence_level_machine", "verdict"}
    _expect_true(not (forbidden & set(result.keys())), "nosqli-sem-01",
                 "research signal must not carry canonical truth fields: %s"
                 % (forbidden & set(result.keys())))


# ===========================================================================
# (F) PRE-MIGRATION AIMY SOURCE AST (documentation of migrated-away symbols)
# ===========================================================================
@pytest.fixture(scope="module")
def aimy_ast():
    if not AIMY_SRC:
        pytest.skip("pre-migration Aimy source snapshot not available")
    with open(AIMY_SRC, encoding="utf-8") as fh:
        return ast.parse(fh.read())


def test_aimy_ast_has_requests_fallback(aimy_ast):
    """[nosqli-pre-01] Aimy builds requests.Session() when sess is None."""
    hits = _has_call_attr(aimy_ast, "Session", parent_id="requests")
    _expect_red(bool(hits), "nosqli-pre-01",
                "Aimy builds requests.Session() (line %s)" % hits)


def test_aimy_ast_has_confidencevoter(aimy_ast):
    """[nosqli-pre-02] Aimy uses ConfidenceVoter self-voting."""
    _expect_red("ConfidenceVoter" in ast.dump(aimy_ast), "nosqli-pre-02",
                "Aimy uses ConfidenceVoter self-voting (mapped to deterministic score)")


def test_aimy_ast_has_payload_engine(aimy_ast):
    """[nosqli-pre-03] Aimy uses payload_engine.generate (migrated to frozen catalog)."""
    _expect_red("payload_engine" in ast.dump(aimy_ast), "nosqli-pre-03",
                "Aimy uses payload_engine.generate (migrated to frozen catalog)")


# ---------------------------------------------------------------------------
# RED classification: split EXPECTED_RED vs UNEXPECTED_FAILURE at runtime.
# ---------------------------------------------------------------------------
_RED_RESULTS = {}


def pytest_runtest_logreport(report):
    if report.when not in ("call", "setup"):
        return
    typename = getattr(getattr(report, "excinfo", None), "typename", "")
    if report.outcome == "passed":
        _RED_RESULTS[report.nodeid] = "GREEN"
    elif report.outcome in ("failed", "errored"):
        _RED_RESULTS[report.nodeid] = (
            "EXPECTED_RED" if typename == "ExpectedRed" else "UNEXPECTED_FAILURE"
        )
        if report.outcome == "errored" and typename != "ExpectedRed":
            report.outcome = "failed"


def pytest_sessionfinish(session, exitstatus):  # noqa: ARG001
    results = dict(_RED_RESULTS)
    green = sum(1 for v in results.values() if v == "GREEN")
    expected_red = sum(1 for v in results.values() if v == "EXPECTED_RED")
    unexpected = sum(1 for v in results.values() if v == "UNEXPECTED_FAILURE")
    total = len(results)
    lines = [
        "# A4-BATCH18-NOSQLI migration contract classification",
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
    _root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    _outdir = os.path.join(_root, "tmp")
    os.makedirs(_outdir, exist_ok=True)
    _fpath = os.path.join(_outdir, "AIMY-A4-BATCH18-NOSQLI-MIGRATION-RED-RESULTS.txt")
    with open(_fpath, "w", encoding="utf-8") as fh:
        fh.write(block)
    session.exitstatus = 1 if unexpected > 0 else 0
    if any(v == "UNEXPECTED_FAILURE" for v in _RED_RESULTS.values()):
        session.exitstatus = 1
