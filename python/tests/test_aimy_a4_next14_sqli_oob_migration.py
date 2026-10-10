# -*- coding: utf-8 -*-
"""
A4-NEXT14: Aimy `tools.sqli_oob` 非 OOB 核心 -> Axiom canonical HttpTransport

Atomic migration-contract test. Verifies the production migration of the Aimy
``tools.sqli_oob.SQLiOOB`` / ``check`` **non-OOB** core into
``axiom.oracle.detectors.sqli_oob``.

Scope (this atomic step only)
-----------------------------
Migrated capability (GREEN destination):
  * ``OOB_PAYLOADS`` frozen deterministic catalog ->
    ``axiom.oracle.detectors._oob_payloads`` (byte-for-byte identical templates)
  * ``SQLiOOB.test_all()`` / ``test_xp_cmdshell()`` injected-``sess`` HTTP/SQLi
    detection loops
  * URL / payload construction (``build_url`` / ``_build_oob_url``)
  * egress strictly through the injected canonical ``HttpTransport`` (->
    ToolRequest -> CurlToolAdapter)

Explicitly EXCLUDED (A4-NEXT14 boundary, statically removed):
  * ``OOBListener`` / ``HTTPServer`` (self-owned second transport)
  * ``threading`` daemon thread
  * ``OOBHandler`` callback receiver
  * self-verdict (no ``Verdict.CONFIRMED`` / ``PromotionGate`` / ``FindingRecord``)

OFFLINE GUARANTEE
-----------------
No real network egress. Every injected transport is an in-memory harness shaped
like the canonical ``HttpTransport`` response path (records ``ToolRequest``).
Real network primitives (``socket`` / ``subprocess`` / ``requests.Session`` /
``threading.Thread``) are spied on and must never be touched by the detector.

RED -> GREEN FLOW
-----------------
Pre-migration the canonical destination ``axiom.oracle.detectors.sqli_oob``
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

from aimy_ref_loader import require_aimy_source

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
PINNED_SHA256 = "430ac7cb3ff6615fbfdb2446fe33ebfec908e93b9848def8ab5b5c9cc1eae71a"
AIMY_SRC_PATH = require_aimy_source("tools/sqli_oob.py")


# ===========================================================================
# Red classification harness (module-local, like A4-NEXT1 / NEXT3).
# ===========================================================================
class ExpectedRed(AssertionError):
    """A clause that is *expected* to fail against the un-migrated source /
    not-yet-migrated canonical destination."""


def _require_destination():
    """Import the migrated destination module; raise ExpectedRed if absent.

    Pre-migration the module does not exist -> EXPECTED_RED. Post-migration it
    imports cleanly -> the caller proceeds to GREEN assertions."""
    try:
        return importlib.import_module("axiom.oracle.detectors.sqli_oob")
    except Exception as exc:  # pragma: no cover - exercised on both sides
        raise ExpectedRed(
            "[sqli-oob-entry-01] canonical destination "
            "axiom.oracle.detectors.sqli_oob is not importable yet "
            "(pre-migration): %r" % (exc,)
        ) from exc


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


def _oob_healthy(call_log):
    """Canonical target that answers every OOB probe (non-OOB core marks a
    finding on any successful GET, mirroring Aimy)."""

    def _target(method, url, payload_bytes=None):
        return _Resp(200, "<html><body>oob probe page</body></html>")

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
                out.add(n.module)  # full dotted module (e.g. http.server)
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
    """[sqli-oob-entry-01] migrated detector lives at
    ``axiom.oracle.detectors.sqli_oob``."""
    _require_destination()  # raises ExpectedRed pre-migration


def test_canonical_entrypoint_symbol_exists():
    """[sqli-oob-entry-02] migrated module exports ``check``."""
    mod = _require_destination()
    _expect_true(hasattr(mod, "check"), "sqli-oob-entry-02",
                 "migrated module must export check()")


def test_canonical_entrypoint_signature_is_injectable_sess():
    """[sqli-oob-entry-03] check(url, param, oob_domain, sess=None, ...) defaults
    sess to None (fail-closed)."""
    mod = _require_destination()
    sig = inspect.signature(mod.check)
    params = sig.parameters
    _expect_true("sess" in params, "sqli-oob-entry-03", "check() must accept sess")
    _expect_true(params.get("sess") is not None and params["sess"].default is None,
                 "sqli-oob-entry-03", "sess must default to None (fail-closed)")


def test_frozen_oob_payload_catalog_exists():
    """[sqli-oob-entry-04] frozen deterministic catalog
    ``axiom.oracle.detectors._oob_payloads.OOB_PAYLOADS`` is a str->str table."""
    cat = importlib.import_module("axiom.oracle.detectors._oob_payloads")
    payloads = getattr(cat, "OOB_PAYLOADS", None)
    _expect_true(isinstance(payloads, dict) and payloads, "sqli-oob-entry-04",
                 "frozen OOB_PAYLOADS catalog missing or empty")
    _expect_true(all(isinstance(k, str) and isinstance(v, str)
                     for k, v in payloads.items()), "sqli-oob-entry-04",
                 "OOB_PAYLOADS must be pure str->str data")


# ===========================================================================
# (B) TRANSPORT BOUNDARY -- AST over the migrated module (RED pre, GREEN post)
# ===========================================================================
def _migrated_tree():
    mod = _require_destination()
    return ast.parse(inspect.getsource(mod))


def test_ast_no_requests_session_fallback():
    """[sqli-oob-net-01] No real requests.Session() built when transport absent."""
    tree = _migrated_tree()
    hits = _has_call_attr(tree, "Session", parent_id="requests")
    _expect_red(len(hits) == 0, "sqli-oob-net-01",
                "migrated detector calls requests.Session() (line %s)" % hits)


def test_ast_no_requests_network_egress():
    """[sqli-oob-net-02] No direct requests.get / requests.post egress."""
    tree = _migrated_tree()
    hits = _has_call_attr(tree, "get", parent_id="requests")
    hits2 = _has_call_attr(tree, "post", parent_id="requests")
    _expect_red(not hits and not hits2, "sqli-oob-net-02",
                "migrated detector calls requests.get/post (get=%s post=%s)" % (hits, hits2))


def test_ast_no_raw_socket_network():
    """[sqli-oob-net-03] No raw socket egress (OOB UDP/TCP listener)."""
    tree = _migrated_tree()
    hits = _has_call_attr(tree, "socket", parent_id="socket")
    _expect_red(not hits, "sqli-oob-net-03",
                "migrated detector uses socket.socket (line %s)" % hits)


def test_ast_no_subprocess():
    """[sqli-oob-net-04] No subprocess egress."""
    tree = _migrated_tree()
    _expect_true("subprocess" not in _imports(tree), "sqli-oob-net-04",
                 "migrated detector must not import subprocess")


def test_ast_no_second_transport_or_oob_thread():
    """[sqli-oob-net-05] No second transport (httpx/aiohttp/socket) or
    detector-owned concurrent fan-out (threading) for OOB."""
    tree = _migrated_tree()
    imps = _imports(tree)
    forbidden = imps & {"socket", "httpx", "aiohttp", "threading"}
    _expect_red(not forbidden, "sqli-oob-net-05",
                "migrated detector owns second transport/threading: %s" % sorted(forbidden))


def test_ast_no_http_server_own_transport():
    """[sqli-oob-net-06] No self-owned HTTPServer transport (OOB listener)."""
    tree = _migrated_tree()
    _expect_true("http.server" not in _imports(tree), "sqli-oob-net-06",
                 "migrated detector must not import http.server (self-owned OOB transport)")


def test_ast_no_oob_listener_own_lifecycle():
    """[sqli-oob-oob-01] No detector-owned OOB listener (OOBListener / HTTPServer).

    Listener-specific markers only (``SQLiOOB`` engine class must NOT count)."""
    tree = _migrated_tree()
    names = set(_func_names(tree)) | {n.name for n in ast.walk(tree)
                                     if isinstance(n, ast.ClassDef) and n.name}
    markers = ("ooblistener", "oobserver", "httpserver", "basehttprequesthandler",
               "start_listener", "stop_listener", "get_callbacks", "oobhandler")
    has_listener = any(any(m in n.lower() for m in markers) for n in names)
    _expect_red(not has_listener, "sqli-oob-oob-01",
                "migrated detector still owns an OOB listener (names=%s)" % sorted(names))


def test_ast_no_callback_receiver():
    """[sqli-oob-oob-02] No OOBHandler / callback receiver semantic."""
    tree = _migrated_tree()
    names = set(_func_names(tree)) | {n.name for n in ast.walk(tree)
                                     if isinstance(n, ast.ClassDef) and n.name}
    has_cb = any(("callback" in n.lower()) for n in names)
    _expect_red(not has_cb, "sqli-oob-oob-02",
                "migrated detector still owns a callback receiver (names=%s)" % sorted(names))


def test_ast_no_direct_confirmed_write():
    """[sqli-oob-prom-01] No direct Verdict.CONFIRMED write / import."""
    tree = _migrated_tree()
    imps = _imports(tree)
    _expect_true("Verdict" not in imps, "sqli-oob-prom-01",
                 "migrated detector must not import Verdict")
    _expect_red(not _has_call_attr(tree, "CONFIRMED", parent_id="Verdict"),
                "sqli-oob-prom-01", "migrated detector writes Verdict.CONFIRMED")


def test_ast_no_promotiongate():
    """[sqli-oob-prom-02] No PromotionGate import / call (promotion is its owner)."""
    tree = _migrated_tree()
    imps = _imports(tree)
    _expect_true("PromotionGate" not in imps, "sqli-oob-prom-02",
                 "migrated detector must not import PromotionGate")
    _expect_red(not _has_call_attr(tree, "promote", parent_id="PromotionGate"),
                "sqli-oob-prom-02", "migrated detector calls PromotionGate")


def test_ast_no_second_state_machine():
    """[sqli-oob-prom-03] No second promotion/state machine or evidence store."""
    tree = _migrated_tree()
    imps = _imports(tree)
    found = [w for w in ("PromotionGate", "Verdict", "FindingStore") if w in imps]
    for n in ast.walk(tree):
        if isinstance(n, ast.Attribute):
            base = n.func.value if isinstance(n, ast.Call) else n.value
            if isinstance(base, ast.Name) and base.id in ("PromotionGate", "Verdict"):
                found.append("%s.%s" % (base.id, n.attr))
    _expect_true(not found, "sqli-oob-prom-03",
                 "migrated detector owns a second state machine: %s" % found)


# ===========================================================================
# (C) TRANSPORT BOUNDARY -- BEHAVIOURAL (RED pre, GREEN post)
# ===========================================================================
@pytest.fixture
def mod():
    return _require_destination()


def test_transport_uses_canonical_egress(mod):
    """[sqli-oob-t-01] detector receives/uses the Axiom canonical transport.

    Every probe the detector issues is recorded as a canonical ``ToolRequest``."""
    call_log = []
    sess = _oob_healthy(call_log)
    result = mod.check("http://offline.local/list.php?id=1", "id", "oob.local",
                       sess=sess, timeout=5.0)
    _expect_true(result.get("vulnerable") is True, "sqli-oob-t-01",
                 "OOB probe must yield vulnerable=True (non-OOB core)")
    _expect_true(len(call_log) >= 1 and all(isinstance(c, ToolRequest) for c in call_log),
                 "sqli-oob-t-01", "every probe must flow through canonical ToolRequest egress")


def test_transport_absent_fails_closed_without_network(mod):
    """[sqli-oob-t-02] sess=None -> fail closed (vulnerable=False), no egress."""
    result = mod.check("http://offline.local/?id=1", "id", "oob.local",
                       sess=None, timeout=5.0)
    _expect_true(result.get("vulnerable") is False, "sqli-oob-t-02",
                 "transport absent must fail closed (vulnerable=False)")


def test_transport_no_requests_session_created(mod, monkeypatch):
    """[sqli-oob-t-03] detector does not create requests.Session()."""
    created = {"n": 0}
    monkeypatch.setattr(mod, "requests", types.SimpleNamespace(
        Session=lambda *a, **k: (created.__setitem__("n", created["n"] + 1) or object()),
        Timeout=type("_T", (Exception,), {})), raising=False)
    mod.check("http://offline.local/?id=1", "id", "oob.local", sess=None, timeout=5.0)
    _expect_true(created["n"] == 0, "sqli-oob-t-03",
                 "detector must not instantiate requests.Session()")


def test_transport_no_socket(mod, monkeypatch):
    """[sqli-oob-t-04] detector does not open a raw socket."""
    def _sock(*a, **k):
        raise AssertionError("socket.socket called by detector")
    monkeypatch.setattr(mod, "socket", types.SimpleNamespace(
        socket=_sock, AF_INET=2, SOCK_DGRAM=2), raising=False)
    sess = _oob_healthy([])
    mod.check("http://offline.local/list.php?id=1", "id", "oob.local", sess=sess, timeout=5.0)


def test_transport_no_subprocess(mod, monkeypatch):
    """[sqli-oob-t-05] detector does not spawn subprocess."""
    def _run(*a, **k):
        raise AssertionError("subprocess.run called by detector")
    monkeypatch.setattr(mod, "subprocess", types.SimpleNamespace(run=_run), raising=False)
    sess = _oob_healthy([])
    mod.check("http://offline.local/list.php?id=1", "id", "oob.local", sess=sess, timeout=5.0)


def test_transport_no_oob_thread(mod, monkeypatch):
    """[sqli-oob-t-06] detector does not spawn an OOB callback thread."""
    def _thread(*a, **k):
        raise AssertionError("threading.Thread called by detector")
    monkeypatch.setattr(mod, "threading", types.SimpleNamespace(Thread=_thread), raising=False)
    sess = _oob_healthy([])
    mod.check("http://offline.local/list.php?id=1", "id", "oob.local", sess=sess, timeout=5.0)


def test_transport_no_http_server(mod, monkeypatch):
    """[sqli-oob-t-07] detector does not own an HTTPServer transport."""
    class _HTTPServer:
        def __init__(self, *a, **k):
            raise AssertionError("http.server.HTTPServer used by detector")

    class _http:
        server = types.SimpleNamespace(HTTPServer=_HTTPServer)

    monkeypatch.setattr(mod, "http", _http, raising=False)
    sess = _oob_healthy([])
    mod.check("http://offline.local/list.php?id=1", "id", "oob.local", sess=sess, timeout=5.0)


def test_transport_no_second_transport(mod, monkeypatch):
    """[sqli-oob-t-08] detector does not create a second transport library."""
    for lib in ("httpx", "aiohttp"):
        def _blocked(*a, _lib=lib, **k):
            raise AssertionError("%s used by detector" % _lib)
        monkeypatch.setattr(mod, lib, types.SimpleNamespace(client=_blocked), raising=False)
    sess = _oob_healthy([])
    mod.check("http://offline.local/list.php?id=1", "id", "oob.local", sess=sess, timeout=5.0)


def test_transport_no_direct_evidence_write(mod, monkeypatch):
    """[sqli-oob-t-09] detector output carries no canonical evidence-store fields."""
    sess = _oob_healthy([])
    result = mod.check("http://offline.local/list.php?id=1", "id", "oob.local",
                       sess=sess, timeout=5.0)
    forbidden = {"finding_id", "promotion_state", "evidence_store",
                 "promotion_gate", "confidence_level_machine", "verdict"}
    _expect_true(not (forbidden & set(result.keys())), "sqli-oob-t-09",
                 "detector output must not carry canonical truth fields: %s"
                 % (forbidden & set(result.keys())))


def test_transport_no_direct_confirmed_write(mod):
    """[sqli-oob-t-10] detector never emits Verdict.CONFIRMED / confirmed."""
    sess = _oob_healthy([])
    result = mod.check("http://offline.local/list.php?id=1", "id", "oob.local",
                       sess=sess, timeout=5.0)
    _expect_true(str(result.get("verdict", "")).upper() != "CONFIRMED", "sqli-oob-t-10",
                 "detector must not emit Verdict.CONFIRMED; got %r" % result.get("verdict"))


def test_transport_no_promotiongate_call(mod, monkeypatch):
    """[sqli-oob-t-11] detector does not call PromotionGate."""
    def _promote(*a, **k):
        raise AssertionError("PromotionGate.promote called by detector")

    class _PG:
        promote = staticmethod(_promote)
    monkeypatch.setattr(mod, "PromotionGate", _PG, raising=False)
    sess = _oob_healthy([])
    mod.check("http://offline.local/list.php?id=1", "id", "oob.local", sess=sess, timeout=5.0)


def test_transport_no_direct_verdict_write(mod, monkeypatch):
    """[sqli-oob-t-12] detector does not write Verdict.CONFIRMED directly."""
    monkeypatch.setattr(mod, "Verdict", types.SimpleNamespace(CONFIRMED="CONFIRMED"),
                        raising=False)
    sess = _oob_healthy([])
    mod.check("http://offline.local/list.php?id=1", "id", "oob.local", sess=sess, timeout=5.0)


# ===========================================================================
# (D) HTTP PATH BEHAVIOURAL CONTRACT (GREEN post)
# ===========================================================================
def test_oob_payload_catalog_is_pure_data(mod):
    """[sqli-oob-http-01] OOB_PAYLOADS catalog is pure str->str data."""
    cat = importlib.import_module("axiom.oracle.detectors._oob_payloads")
    payloads = cat.OOB_PAYLOADS
    _expect_true(isinstance(payloads, dict) and payloads, "sqli-oob-http-01",
                 "OOB_PAYLOADS must be non-empty dict")
    _expect_true(all(isinstance(k, str) and isinstance(v, str)
                     for k, v in payloads.items()), "sqli-oob-http-01",
                 "OOB_PAYLOADS must be pure str->str data")


def test_test_all_produces_research_signal(mod):
    """[sqli-oob-http-02] test_all() -> research signal via canonical egress."""
    call_log = []
    sess = _oob_healthy(call_log)
    eng = mod.SQLiOOB(sess=sess, timeout=5.0)
    result = eng.test_all("http://offline.local/list.php?id=1", "id", "oob.local")
    _expect_true(result.get("vulnerable") is True, "sqli-oob-http-02",
                 "test_all must yield vulnerable=True (non-OOB core)")
    _expect_true(result.get("type") == "oob", "sqli-oob-http-02",
                 "type must be 'oob'")
    _expect_true(len(result.get("findings", [])) >= 1, "sqli-oob-http-02",
                 "must emit findings for the OOB probes")
    _expect_true(len(call_log) >= 1 and all(isinstance(c, ToolRequest) for c in call_log),
                 "sqli-oob-http-02", "probes flow through canonical ToolRequest egress")


def test_test_xp_cmdshell_produces_research_signal(mod):
    """[sqli-oob-http-03] test_xp_cmdshell() -> research signal via canonical egress."""
    call_log = []
    sess = _oob_healthy(call_log)
    eng = mod.SQLiOOB(sess=sess, timeout=5.0)
    result = eng.test_xp_cmdshell("http://offline.local/list.php?id=1", "id", "oob.local")
    _expect_true(result.get("vulnerable") is True, "sqli-oob-http-03",
                 "test_xp_cmdshell must yield vulnerable=True (non-OOB core)")
    _expect_true(result.get("type") == "oob_xp_cmdshell", "sqli-oob-http-03",
                 "type must be 'oob_xp_cmdshell'")
    _expect_true(len(call_log) >= 1 and all(isinstance(c, ToolRequest) for c in call_log),
                 "sqli-oob-http-03", "probes flow through canonical ToolRequest egress")


def test_build_url_injects_param(mod):
    """[sqli-oob-http-04] build_url deterministically injects param=value (pure)."""
    built = mod.build_url("http://h/p?a=1", "id", "1'")
    q = urllib.parse.urlparse(built).query
    qs = urllib.parse.parse_qs(q)
    _expect_true(qs.get("id") == ["1'"], "sqli-oob-http-04",
                 "build_url must inject the injection param")


def test_oob_build_url_appends_param(mod):
    """[sqli-oob-http-05] _build_oob_url appends param=value to the target URL."""
    built = mod._build_oob_url("http://h/p?x=1", "id", "1'")
    q = urllib.parse.urlparse(built).query
    qs = urllib.parse.parse_qs(q)
    _expect_true(qs.get("id") == ["1'"], "sqli-oob-http-05",
                 "_build_oob_url must append the injection param")


# ===========================================================================
# (E) SEMANTIC BOUNDARY -- research signal, not technical truth (GREEN post)
# ===========================================================================
def test_result_is_research_signal_not_confirmed(mod):
    """[sqli-oob-sem-01] OOB result = research signal / candidate, NOT
    truth/CONFIRMED."""
    sess = _oob_healthy([])
    result = mod.check("http://offline.local/list.php?id=1", "id", "oob.local",
                       sess=sess, timeout=5.0)
    _expect_true(result.get("vulnerable") is True, "sqli-oob-sem-01",
                 "must produce a research signal (vulnerable=True)")
    _expect_true(str(result.get("verdict", "")).upper() != "CONFIRMED", "sqli-oob-sem-01",
                 "detector must not self-declare confirmed; got %r" % result.get("verdict"))
    forbidden = {"finding_id", "promotion_state", "evidence_store",
                 "promotion_gate", "confidence_level_machine", "verdict"}
    _expect_true(not (forbidden & set(result.keys())), "sqli-oob-sem-01",
                 "research signal must not carry canonical truth fields: %s"
                 % (forbidden & set(result.keys())))


# ===========================================================================
# (F) PRE-MIGRATION AIMY SOURCE AST (documentation of migrated-away symbols)
# ===========================================================================
@pytest.fixture(scope="module")
def aimy_ast():
    with open(AIMY_SRC_PATH, encoding="utf-8") as fh:
        return ast.parse(fh.read())


def test_aimy_ast_has_oob_listener(aimy_ast):
    """[sqli-oob-pre-01] Aimy owns OOBListener (migrated away -> EXPECTED_RED doc)."""
    names = set(_func_names(aimy_ast)) | {n.name for n in ast.walk(aimy_ast)
                                         if isinstance(n, ast.ClassDef) and n.name}
    _expect_red(any("oob" in n.lower() for n in names), "sqli-oob-pre-01",
                "Aimy owns OOBListener (dropped in migration)")


def test_aimy_ast_has_http_server(aimy_ast):
    """[sqli-oob-pre-02] Aimy imports http.server for its OOB transport."""
    _expect_red("http.server" in _imports(aimy_ast), "sqli-oob-pre-02",
                "Aimy imports http.server (dropped in migration)")


def test_aimy_ast_has_threading(aimy_ast):
    """[sqli-oob-pre-03] Aimy owns a threading.Thread for the OOB listener."""
    _expect_red("threading" in _imports(aimy_ast), "sqli-oob-pre-03",
                "Aimy imports threading (dropped in migration)")


def test_aimy_ast_has_requests_fallback(aimy_ast):
    """[sqli-oob-pre-04] Aimy builds requests.Session() when sess is None."""
    hits = _has_call_attr(aimy_ast, "Session", parent_id="requests")
    _expect_red(bool(hits), "sqli-oob-pre-04",
                "Aimy builds requests.Session() (line %s)" % hits)


# ---------------------------------------------------------------------------
# RED classification: split EXPECTED_RED vs UNEXPECTED_FAILURE at runtime.
# ---------------------------------------------------------------------------
_RED_RESULTS = {}


def pytest_runtest_logreport(report):
    if report.when != "call":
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
    unexpected = sum(1 for v in results.values() if v.startswith("UNEXPECTED_FAILURE"))
    total = len(results)

    lines = [
        "# A4-NEXT14-SQLI OOB migration contract classification",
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
    _fpath = os.path.join(_outdir, "AIMY-A4-NEXT14-SQLI-OOB-MIGRATION-RED-RESULTS.txt")
    with open(_fpath, "w", encoding="utf-8") as fh:
        fh.write(block)
    sys.__stderr__.write("[sessionfinish] wrote %d results to %s\n" % (len(results), _fpath))
    sys.__stderr__.flush()
    session.exitstatus = 1 if unexpected > 0 else 0
