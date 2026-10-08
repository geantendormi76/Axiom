# -*- coding: utf-8 -*-
"""
A4-NEXT1: Aimy CMDi Detector -> Axiom canonical Oracle/Detector layer
PRE-MIGRATION RED CONTRACT

Scope (this atomic step only)
-----------------------------
Freeze the *migration requirement* for the Aimy ``tools/cmdi_detector.check``
capability. This file does NOT migrate production code and does NOT implement
the GREEN destination. It asserts, against:

  (a) the canonical destination module ``axiom.oracle.detectors.cmdi_detector``
      (does not exist yet -> EXPECTED_RED for existence/entry clauses), and
  (b) the pre-migration Aimy source snapshot
      (``/tmp/aimy-ext/tools/cmdi_detector.py`` at pinned commit
      2f68e36ce6ee7860876dd034574f5dbefcb8c8d0, sha256
      b89b7c829b6e248bb3dfded7df64f9133fbd54324b39cd448525eca85001d90c),

which architecture-boundary invariants the *migrated* detector must satisfy.

Every failing clause is classified as either:

  * EXPECTED_RED   -- the invariant is currently violated by the un-migrated
                      Aimy source (or the canonical destination does not exist
                      yet). It flips GREEN only after the production migration,
                      which is OUT OF SCOPE here.
  * UNEXPECTED_FAILURE -- a pure-algorithm / invariant clause that must already
                      hold and therefore signals a real defect.
  * GREEN          -- the invariant already holds.

OFFLINE GUARANTEE
-----------------
No real network egress is performed. Any injected transport is an in-memory
harness shaped like the canonical ``HttpTransport`` response path. The Aimy
``_OobServer`` UDP listener is monkeypatched out of existence for the behaviour
clauses so that no real UDP socket is bound during the run.
"""
from __future__ import annotations

import ast
import importlib.util
import os
import sys
import types
import urllib.parse

import pytest

# ---------------------------------------------------------------------------
# Canonical Axiom execution-boundary imports (the contract surface)
# ---------------------------------------------------------------------------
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
# Locate the pre-migration Aimy source snapshot.
# ---------------------------------------------------------------------------
PINNED_COMMIT = "2f68e36ce6ee7860876dd034574f5dbefcb8c8d0"
PINNED_SHA256 = "b89b7c829b6e248bb3dfded7df64f9133fbd54324b39cd448525eca85001d90c"
SOURCE_PATH = "tools/cmdi_detector.py"

AIMY_CANDIDATES = [
    os.environ.get("AIMY_CMDI_SRC"),
    "/tmp/aimy-ext/tools/cmdi_detector.py",
    os.path.join(os.getcwd(), "tools", "cmdi_detector.py"),
]


def _resolve_aimy_src():
    for c in AIMY_CANDIDATES:
        if c and os.path.exists(c):
            return c
    return None


AIMY_SRC_PATH = _resolve_aimy_src()


def _install_fake_requests_stub():
    """Inject a minimal ``requests`` at the transport boundary so the Aimy
    detector can be imported and exercised OFFLINE without the real network
    library. This mocks the transport boundary, not the detector core logic."""
    stub = types.SimpleNamespace(
        Session=type("Session", (), {"verify": False}),
        Timeout=type("Timeout", (Exception,), {}),
    )
    sys.modules["requests"] = stub
    return stub


def _install_fake_urllib3_stub():
    """log_utils imports urllib3 (for warning suppression). The Axiom test env
    does not ship urllib3, so provide a minimal stub at this leaf boundary."""
    urllib3_mod = types.ModuleType("urllib3")
    exceptions_mod = types.ModuleType("urllib3.exceptions")
    exceptions_mod.InsecureRequestWarning = type("InsecureRequestWarning", (Warning,), {})
    urllib3_mod.disable_warnings = lambda *a, **k: None
    urllib3_mod.exceptions = exceptions_mod
    sys.modules["urllib3"] = urllib3_mod
    sys.modules["urllib3.exceptions"] = exceptions_mod
    return urllib3_mod


def _load_py_module(aimy_root, dotted_name, rel_path):
    """Load a single Aimy source file as module ``dotted_name`` (bypassing the
    heavy ``tools/__init__.py`` eager import of the whole tool tree)."""
    abs_path = os.path.join(aimy_root, rel_path)
    spec = importlib.util.spec_from_file_location(dotted_name, abs_path)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[dotted_name] = mod
    spec.loader.exec_module(mod)
    return mod


def _load_aimy_runtime():
    """Import ONLY the real periphery that ``cmdi_detector`` depends on, in
    dependency order, by loading each submodule file directly. This preserves
    the REAL detector heuristic + payload directory + confidence voting, and
    stubs only the missing leaf (urllib3) and the transport boundary (requests).

    Returns the ``cmdi_detector`` module object.
    """
    assert AIMY_SRC_PATH, (
        "pre-migration Aimy source not found; set AIMY_CMDI_SRC to %s" % SOURCE_PATH
    )
    aimy_root = os.path.dirname(os.path.dirname(AIMY_SRC_PATH))
    tools_dir = os.path.join(aimy_root, "tools")
    engine_dir = os.path.join(aimy_root, "engine")

    # Fake package holders so bare ``tools.*`` / ``engine.*`` imports resolve to
    # the individually-loaded submodules (not the eager tools/__init__.py).
    tools_pkg = types.ModuleType("tools")
    tools_pkg.__path__ = [tools_dir]
    sys.modules["tools"] = tools_pkg
    engine_pkg = types.ModuleType("engine")
    engine_pkg.__path__ = [engine_dir]
    sys.modules["engine"] = engine_pkg

    _install_fake_requests_stub()
    _install_fake_urllib3_stub()
    if aimy_root not in sys.path:
        sys.path.insert(0, aimy_root)

    # Dependency order.
    _load_py_module(aimy_root, "tools.settings", os.path.join("tools", "settings.py"))
    _load_py_module(aimy_root, "tools.log_utils", os.path.join("tools", "log_utils.py"))
    _load_py_module(aimy_root, "tools.http_client", os.path.join("tools", "http_client.py"))
    _load_py_module(aimy_root, "tools.payload_engine", os.path.join("tools", "payload_engine.py"))
    _load_py_module(aimy_root, "tools.response_profiler", os.path.join("tools", "response_profiler.py"))
    for name in ("config", "cvss", "diff", "layering", "reproducibility"):
        _load_py_module(aimy_root, "engine.%s" % name, os.path.join("engine", "%s.py" % name))
    _load_py_module(aimy_root, "tools.verification_oracle",
                    os.path.join("tools", "verification_oracle.py"))
    # The detector itself.
    spec = importlib.util.spec_from_file_location("aimy_cmdi_snapshot", AIMY_SRC_PATH)
    mod = importlib.util.module_from_spec(spec)
    sys.modules["aimy_cmdi_snapshot"] = mod
    spec.loader.exec_module(mod)
    return mod


def _code_only(src: str) -> str:
    """Strip comments and string literals so prose (e.g. 'targets' in comments)
    does not false-positive against code-level expansion heuristics."""
    import tokenize
    import io

    out = []
    try:
        for tok in tokenize.generate_tokens(io.StringIO(src).readline):
            if tok.type in (tokenize.COMMENT, tokenize.STRING):
                continue
            out.append(tok.string)
    except tokenize.TokenError:
        return src
    return " ".join(out)


def _load_aimy_module():
    """Load the pre-migration Aimy ``cmdi_detector`` with its real periphery."""
    return _load_aimy_runtime()


# ---------------------------------------------------------------------------
# Red classification harness
# ---------------------------------------------------------------------------
class ExpectedRed(AssertionError):
    """A clause that is *expected* to fail against the un-migrated source."""


# clause-id -> classification intent
_CLASSIFICATION = {}


def red_clause(clause_id: str):
    def deco(fn):
        _CLASSIFICATION[fn.__name__] = clause_id
        return fn
    return deco


def _expect_red(cond: bool, clause_id: str, msg: str) -> None:
    """Assert ``cond``. If it fails, raise ExpectedRed (classified EXPECTED_RED).

    Used for invariants that the un-migrated Aimy source is *known* to violate
    (second egress / requests fallback / OOB socket / self-promotion). Those
    failures are EXPECTED_RED and flip GREEN only after migration.
    """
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


def _output_like(call_log):
    """A canonical target that reflects `uid=0(root)` for the `; id` payload."""

    def _target(method, url, payload_bytes, param="id"):
        low = urllib.parse.unquote(url).lower()
        pl = urllib.parse.unquote(
            urllib.parse.parse_qs(urllib.parse.urlparse(url).query).get(param, [""])[0]
        )
        if "; id" in pl or "| id" in pl or "$(id)" in pl:
            return _Resp(200, "<html><body>uid=0(root) gid=0(root) groups=0(root)</body></html>")
        return _Resp(200, "<html><body>clean nominal page body</body></html>")

    return _FakeCanonicalSess(_target, call_log)


# ---------------------------------------------------------------------------
# AST helpers over a detector source string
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
# (a) CANONICAL DESTINATION EXISTENCE / ENTRY CONTRACT
# ===========================================================================
_CANONICAL_IMPORT_ERROR = None


def test_canonical_destination_module_exists():
    """[cmdi-entry-01] The migrated detector must live at the pinned Axiom
    destination: ``axiom.oracle.detectors.cmdi_detector``.

    Pre-migration the destination does not exist yet, so this is EXPECTED_RED;
    it flips GREEN only after the production migration.
    """
    global _CANONICAL_IMPORT_ERROR
    try:
        from axiom.oracle.detectors import cmdi_detector  # noqa: F401
    except Exception as exc:  # pragma: no cover - exercised on both sides
        _CANONICAL_IMPORT_ERROR = exc
        raise ExpectedRed(
            "[cmdi-entry-01] canonical destination "
            "axiom.oracle.detectors.cmdi_detector is not importable yet "
            "(pre-migration): %r" % (exc,)
        )


def test_canonical_entrypoint_symbol_exists():
    """[cmdi-entry-02] The migrated module must export the ``check`` entry."""
    try:
        from axiom.oracle.detectors import cmdi_detector
        _expect_true(hasattr(cmdi_detector, "check"), "cmdi-entry-02",
                     "migrated module must export check()")
    except ImportError:
        raise ExpectedRed("[cmdi-entry-02] cannot verify entry: module missing (pre-migration)")


def test_canonical_entrypoint_signature_is_injectable_sess():
    """[cmdi-entry-03] check(url, param, sess=None, ...) must accept an injected
    transport and default sess to a fail-closed placeholder (no real network)."""
    try:
        from axiom.oracle.detectors import cmdi_detector
        import inspect
        sig = inspect.signature(cmdi_detector.check)
        params = sig.parameters
        _expect_true("sess" in params, "cmdi-entry-03", "check() must accept sess")
        _expect_true(params.get("sess") is not None and params["sess"].default is None,
                     "cmdi-entry-03", "sess must default to None (fail-closed)")
    except ImportError:
        raise ExpectedRed("[cmdi-entry-03] cannot verify signature: module missing")


# ===========================================================================
# (b) PRE-MIGRATION AIMY SOURCE: AST BOUNDARY INVARIANTS
# ===========================================================================
@pytest.fixture(scope="module")
def aimy_ast():
    if not AIMY_SRC_PATH:
        pytest.skip("pre-migration Aimy source snapshot not available")
    with open(AIMY_SRC_PATH, encoding="utf-8") as fh:
        return ast.parse(fh.read())


# A4-NEXT4 test-baseline cleanup: these pre-migration Aimy-source assertions are
# Class B archaeology (RED evidence that the un-migrated source violates the
# invariant). They are NOT current Axiom regression (Class A), so they must not
# count as suite-level failures. Marked xfail so pytest reports them as
# xfailed (explicitly labeled, self-documenting) instead of failed; the
# conftest RED classifier still records them as EXPECTED_RED evidence.
@pytest.mark.xfail(strict=False, reason="A4-NEXT1 archaeology: pre-migration Aimy source violates cmdi-net-01 (builds requests.Session second egress); flips GREEN post-migration")
def test_ast_no_requests_session_fallback(aimy_ast):
    """[cmdi-net-01] Detector must NOT build a real requests.Session() when the
    transport is absent. The Aimy source currently does -> EXPECTED_RED."""
    hits = _has_call_attr(aimy_ast, "Session", parent_id="requests")
    _expect_red(len(hits) == 0, "cmdi-net-01",
                "Aimy check() calls requests.Session() (line %s); migrated must fail closed" % hits)


@pytest.mark.xfail(strict=False, reason="A4-NEXT1 archaeology: pre-migration Aimy source violates cmdi-net-02 (imports requests directly); flips GREEN post-migration")
def test_ast_no_requests_import_for_direct_egress(aimy_ast):
    """[cmdi-net-02] The migrated detector must not import `requests` for its own
    egress (transport is injected). Aimy imports requests -> EXPECTED_RED."""
    imps = _imports(aimy_ast)
    _expect_red("requests" not in imps, "cmdi-net-02",
                "Aimy imports requests directly; migrated detector must not")


@pytest.mark.xfail(strict=False, reason="A4-NEXT1 archaeology: pre-migration Aimy source violates cmdi-net-03 (_OobServer binds raw UDP socket / OOB); flips GREEN post-migration")
def test_ast_no_raw_socket_network(aimy_ast):
    """[cmdi-net-03] Detector must not open a raw socket for its own network.
    Aimy's _OobServer binds a UDP socket -> EXPECTED_RED."""
    hits = _has_call_attr(aimy_ast, "socket", parent_id="socket")
    hits2 = _has_call_attr(aimy_ast, "create_connection", parent_id="socket")
    _expect_red(not hits and not hits2, "cmdi-net-03",
                "Aimy uses socket.socket (raw OOB listener); migrated must not own a second transport")


@pytest.mark.xfail(strict=False, reason="A4-NEXT1 archaeology: pre-migration Aimy source violates cmdi-net-04 (owns socket second transport); flips GREEN post-migration")
def test_ast_no_second_transport_import(aimy_ast):
    """[cmdi-net-04] No second transport library (httpx/aiohttp) owned by the
    detector. Aimy uses requests + raw socket -> EXPECTED_RED for socket."""
    imps = _imports(aimy_ast)
    forbidden = imps & {"socket", "httpx", "aiohttp"}
    _expect_red(not forbidden, "cmdi-net-04",
                "Aimy owns second transport(s): %s" % sorted(forbidden))


def test_ast_no_subprocess(aimy_ast):
    """[cmdi-net-05] Detector must not spawn subprocess for egress. (Aimy's own
    module has none; http_client does but is not in the call graph.)"""
    imps = _imports(aimy_ast)
    _expect_true("subprocess" not in imps, "cmdi-net-05",
                 "cmdi_detector.py must not import subprocess")


def test_ast_no_browser_playwright(aimy_ast):
    """[cmdi-net-06] No browser/Playwright egress owned by the detector."""
    imps = _imports(aimy_ast)
    _expect_true(not (imps & {"playwright", "selenium"}), "cmdi-net-06",
                 "cmdi_detector.py must not import a browser driver")


@pytest.mark.xfail(strict=False, reason="A4-NEXT1 archaeology: pre-migration Aimy source violates cmdi-net-07 (owns threading.Thread for OOB concurrent fan-out); flips GREEN post-migration")
def test_ast_no_threadpool_concurrent_fanout(aimy_ast):
    """[cmdi-net-07] No detector-owned ThreadPoolExecutor / concurrent.futures
    network fan-out. Aimy owns a threading.Thread for the OOB listener ->
    EXPECTED_RED for detector-owned concurrent network."""
    imps = _imports(aimy_ast)
    hits = []
    for n in ast.walk(aimy_ast):
        if isinstance(n, ast.Name) and n.id == "ThreadPoolExecutor":
            hits.append(n.lineno)
    _expect_red("concurrent.futures" not in imps and "threading" not in imps,
                "cmdi-net-07",
                "Aimy owns a threading.Thread for OOB (line-level) -> migrated must not own concurrent network fan-out; "
                "ThreadPoolExecutor direct hits=%s" % hits)


def test_ast_no_oob_listener_own_lifecycle(aimy_ast):
    """[cmdi-net-08] The detector must not own a DNS/HTTP OOB callback listener
    (a second bidirectional transport). Aimy defines _OobServer -> EXPECTED_RED."""
    names = _func_names(aimy_ast)
    has_oob = any("oob" in n.lower() for n in names)
    _expect_red(not has_oob, "cmdi-net-08",
                "Aimy owns an _OobServer listener; migrated must delegate OOB to a canonical mechanism or drop it")


def test_ast_no_auto_target_expansion(aimy_ast):
    """[cmdi-exp-01] No automatic target/URL expansion (single url+param only)."""
    import re as _re
    if AIMY_SRC_PATH:
        with open(AIMY_SRC_PATH, encoding="utf-8") as fh:
            src = _code_only(fh.read())
    else:
        src = ast.dump(aimy_ast)
    # Word-boundary patterns for a target set that the detector mutates/discovers.
    expand_signals = [r"\btargets\b", r"\bexpand_targets\b", r"\btarget_pool\b",
                      r"\bdiscovery\b", r"\btarget_list\b"]
    found = [w for w in expand_signals if _re.search(w, src)]
    _expect_true(not found, "cmdi-exp-01",
                 "cmdi_detector.py must not contain auto target-expansion logic")


def test_ast_no_auto_method_expansion(aimy_ast):
    """[cmdi-exp-02] No automatic HTTP-method expansion (GET only)."""
    import re as _re
    if AIMY_SRC_PATH:
        with open(AIMY_SRC_PATH, encoding="utf-8") as fh:
            src = _code_only(fh.read())
    else:
        src = ast.dump(aimy_ast)
    # Word-boundary match to avoid the "PUT" substring inside "OUTPUT_INDICATORS".
    expand_signals = [r"\bmethods_to_try\b", r"\bmethod_pool\b", r"\bmethod_expansion\b",
                      r"\bPOST\b", r"\bPUT\b", r"\bPATCH\b", r"\bDELETE\b"]
    found = [w for w in expand_signals if _re.search(w, src)]
    _expect_true(not found, "cmdi-exp-02",
                 "cmdi_detector.py must not auto-expand HTTP methods")


def test_ast_no_direct_promotion_state_machine(aimy_ast):
    """[cmdi-prom-01] Detector must not own a second promotion/state machine or
    write canonical evidence/store. Aimy has a pure ConfidenceVoter (no store)."""
    tree = aimy_ast
    machine_keywords = ["PromotionGate", "promotion_state", "evidence_store", "state_machine", "FindingStore"]
    src = ast.dump(tree)
    found = [w for w in machine_keywords if w in src]
    _expect_true(not found, "cmdi-prom-01",
                 "cmdi_detector.py must not own a promotion/state machine or evidence store")


# ===========================================================================
# (b2) BEHAVIOURAL CONTRACT against the runnable Aimy source
# ===========================================================================
@pytest.fixture(scope="module")
def aimy_mod():
    if not AIMY_SRC_PATH:
        pytest.skip("pre-migration Aimy source snapshot not available")
    return _load_aimy_module()


def test_payload_heuristic_generates_cmdi_signals(aimy_mod):
    """[cmdi-payload-01] Pure payload model: generate() yields CMDI output/time/
    blind_oob payloads; render_oob_payload substitutes placeholders."""
    gen = aimy_mod.generate
    out = gen("cmdi", "output", "all")
    tm = gen("cmdi", "time", "all")
    oob = gen("cmdi", "blind_oob", "all")
    _expect_true(len(out) >= 1 and all("payload" in e for e in out), "cmdi-payload-01",
                 "generate(cmdi,output) must emit payloads")
    _expect_true(len(tm) >= 1, "cmdi-payload-02", "generate(cmdi,time) must emit payloads")
    _expect_true(len(oob) >= 1, "cmdi-payload-03", "generate(cmdi,blind_oob) must emit payloads")
    rendered = aimy_mod.render_oob_payload("; nslookup {{oob_domain}}", "aaa.bbb.oob", "")
    _expect_true("aaa.bbb.oob" in rendered and "{{" not in rendered, "cmdi-payload-04",
                 "render_oob_payload must substitute {{oob_domain}}")


def test_build_url_injects_param(aimy_mod):
    """[cmdi-payload-05] build_url must deterministically inject param=value into
    the query (pure, no I/O)."""
    built = aimy_mod.build_url("http://h/p?a=1", "id", "; id")
    q = urllib.parse.urlparse(built).query
    qs = urllib.parse.parse_qs(q)
    _expect_true(qs.get("id") == ["; id"], "cmdi-payload-05",
                 "build_url must inject the injection param")


def test_output_signal_produces_research_signal_not_confirmed(aimy_mod, monkeypatch):
    """[cmdi-signal-01] Given a deterministic canonical output signal, the
    detector must emit a research signal (vulnerable + type + evidence) and must
    NOT self-promote to CONFIRMED. _OobServer is stubbed to stay offline."""
    if not AIMY_SRC_PATH:
        pytest.skip("pre-migration Aimy source snapshot not available")

    # Stub the OOB listener so no real UDP socket is bound and no callback arrives.
    class _StubOob:
        used_public = True

        def __init__(self, *a, **k):
            pass

        def start(self):
            return "http://oob.local/", "aaa.oob"

        def stop(self):
            pass

    monkeypatch.setattr(aimy_mod, "_OobServer", _StubOob)

    call_log = []
    sess = _output_like(call_log)
    result = aimy_mod.check("http://offline.local/list.php?id=1", "id",
                            sess=sess, timeout=5.0)
    # Research signal produced through the injected canonical transport.
    _expect_true(result.get("vulnerable") is True, "cmdi-signal-01",
                 "output reflection must yield vulnerable=True")
    _expect_true(result.get("type") in ("output", "time", "oob_callback"), "cmdi-signal-02",
                 "type must be a research-signal category")
    _expect_true(len(call_log) >= 1 and all(isinstance(c, ToolRequest) for c in call_log),
                 "cmdi-signal-03", "every probe must flow through the canonical ToolRequest egress")
    # Must NOT self-promote to CONFIRMED (promotion belongs to the Oracle/PromotionGate).
    _expect_true(result.get("confidence") != "confirmed", "cmdi-prom-02",
                 "detector must not enter CONFIRMED directly; got %r" % result.get("confidence"))


@pytest.mark.xfail(strict=False, reason="A4-NEXT1 archaeology: pre-migration Aimy source violates cmdi-net-09 (check(sess=None) builds real requests.Session, fails open); flips GREEN post-migration")
def test_transport_absent_fails_closed_without_network(aimy_mod, monkeypatch):
    """[cmdi-net-09] With sess=None the detector must fail closed and must NOT
    create a real requests.Session (second egress). Aimy creates one ->
    EXPECTED_RED."""
    # Stub the OOB listener so no real UDP socket is bound during this run.
    class _StubOob:
        used_public = True

        def __init__(self, *a, **k):
            pass

        def start(self):
            return "http://oob.local/", "aaa.oob"

        def stop(self):
            pass

    monkeypatch.setattr(aimy_mod, "_OobServer", _StubOob)

    created = {"count": 0}

    class _FakeSession:
        verify = False

        def __init__(self, *a, **k):
            created["count"] += 1

        def get(self, url, timeout=None):
            return _Resp(200, "<html><body>clean</body></html>")

        def post(self, url, data=None, timeout=None):
            return _Resp(200, "<html><body>clean</body></html>")

    fake_requests = types.SimpleNamespace(
        Session=lambda *a, **k: _FakeSession(),
        Timeout=type("_Timeout", (Exception,), {}),
    )
    monkeypatch.setattr(aimy_mod, "requests", fake_requests)

    result = aimy_mod.check("http://offline.local/?id=1", "id", sess=None, timeout=5.0)
    _expect_red(created["count"] == 0, "cmdi-net-09",
                "Aimy check(sess=None) creates a real requests.Session (%d); migrated must fail closed with no egress"
                % created["count"])
    _expect_true(result.get("vulnerable") is False, "cmdi-net-10",
                 "transport absent must fail closed (vulnerable=False)")


def test_output_signal_does_not_write_canonical_evidence_store(aimy_mod, monkeypatch):
    """[cmdi-prom-03] The returned dict is a research-signal payload; it must not
    carry canonical finding/promotion fields (no detector-owned evidence store)."""
    if not AIMY_SRC_PATH:
        pytest.skip("pre-migration Aimy source snapshot not available")

    class _StubOob:
        used_public = True

        def __init__(self, *a, **k):
            pass

        def start(self):
            return "http://oob.local/", "aaa.oob"

        def stop(self):
            pass

    monkeypatch.setattr(aimy_mod, "_OobServer", _StubOob)
    call_log = []
    sess = _output_like(call_log)
    result = aimy_mod.check("http://offline.local/list.php?id=1", "id",
                            sess=sess, timeout=5.0)
    forbidden_fields = {"finding_id", "promotion_state", "evidence_store",
                        "promotion_gate", "confidence_level_machine"}
    _expect_true(not (forbidden_fields & set(result.keys())), "cmdi-prom-03",
                 "detector output must not carry canonical evidence-store fields: %s"
                 % (forbidden_fields & set(result.keys())))


# ---------------------------------------------------------------------------
# RED classification: split EXPECTED_RED vs UNEXPECTED_FAILURE at runtime
# ---------------------------------------------------------------------------
_RED_RESULTS = {}  # nodeid -> "GREEN" | "EXPECTED_RED" | "UNEXPECTED_FAILURE"


def pytest_runtest_logreport(report):
    """Classify every call outcome:
      * ExpectedRed  -> EXPECTED_RED   (pre-migration violation, flips GREEN post-migration)
      * AssertionError -> UNEXPECTED_FAILURE (a real defect in an already-held invariant)
      * passed       -> GREEN
    """
    if report.when != "call":
        return
    typename = getattr(report, "excinfo", None)
    typename = getattr(typename, "typename", "")
    if report.outcome == "passed":
        _RED_RESULTS[report.nodeid] = "GREEN"
    elif report.outcome == "failed":
        _RED_RESULTS[report.nodeid] = (
            "EXPECTED_RED" if typename == "ExpectedRed" else "UNEXPECTED_FAILURE"
        )


def pytest_sessionfinish(session, exitstatus):  # noqa: ARG001
    results = dict(_RED_RESULTS)
    green = sum(1 for v in results.values() if v == "GREEN")
    expected_red = sum(1 for v in results.values() if v == "EXPECTED_RED")
    unexpected = sum(1 for v in results.values() if v == "UNEXPECTED_FAILURE")
    total = len(results)

    lines = [
        "# A4-NEXT1-CMDI RED contract classification",
        "total %d" % total,
        "GREEN %d" % green,
        "EXPECTED_RED %d" % expected_red,
        "UNEXPECTED_FAILURE %d" % unexpected,
    ]
    for nodeid, status in sorted(results.items()):
        lines.append("result %s => %s" % (nodeid.split("::")[-1], status))
    block = "\n".join(lines) + "\n"
    # Write to the REAL stderr (bypass pytest's capture) and to a summary file.
    try:
        sys.__stderr__.write(block)
        sys.__stderr__.flush()
    except Exception:
        pass
    try:
        import os as _os
        # test file: <root>/python/tests/... ; repo root is two levels up from here.
        _root = _os.path.dirname(_os.path.dirname(_os.path.dirname(os.path.abspath(__file__))))
        _outdir = "/tmp/a4_cmdi_red_sum"
        _os.makedirs(_outdir, exist_ok=True)
        with open(_os.path.join(_outdir, "AIMY-A4-NEXT1-CMDI-RED-RESULTS.txt"), "w",
                  encoding="utf-8") as _fh:
            _fh.write(block)
    except Exception:
        pass

    # A *clean* RED run has only GREEN + EXPECTED_RED failures. Any
    # UNEXPECTED_FAILURE means an invariant that should already hold is broken,
    # so surface it as a non-zero exit to fail CI loudly.
    if unexpected > 0:
        session.exitcode = 1
