# -*- coding: utf-8 -*-
"""
A4-02-C: Detector Execution Boundary Adaptation Contract -- RED Contract Tests

Purpose
-------
Lock the *architecture boundary* contract between the Aimy core detector
algorithm and the Axiom-owned execution boundary, WITHOUT modifying the
detector algorithm, payloads, thresholds, ordering or parity tests.

    Aimy core detector algorithm
            ↓
    Axiom-owned execution boundary   (single canonical egress: CurlToolAdapter)

NOT

    Detector
     ├── Axiom transport
     └── Aimy requests/session        <-- forbidden second egress

The contract is enforced by the Axiom canonical transport layer only:

    HttpTransport.request()  ->  ToolRequest  ->  CurlToolAdapter.execute()  ->  subprocess curl

This test file is fully OFFLINE. It never touches a real target and never
opens a real socket. The only injected transport is a deterministic
in-memory harness that records/forwards through the canonical egress.

RED state (A4-02-B confirmed violations, still present in sql_injection.py):
  1. sql_injection.py ThreadPoolExecutor fans out HTTP directly (union probes)
  2. transport absent -> requests.Session() builds a SECOND physical egress

Tests are split into:
  * GREEN contract tests  -- assert the satisfiable Axiom boundary contract
  * RED contract tests    -- assert the two forbidden second-egress invariants
                            (currently FAIL against the un-migrated detector;
                             they will flip GREEN only after the production
                             migration fix, which is OUT OF SCOPE for A4-02-C)
"""
from __future__ import annotations

import ast
import re
import sys
import types
import urllib.parse

import pytest

# ---------------------------------------------------------------------------
# Canonical Axiom execution-boundary imports (the contract surface)
# ---------------------------------------------------------------------------
# Import the detector package FIRST to fully initialize the axiom package graph
# and avoid the transport<->curl_adapter<->brain circular import at collection.
from axiom.oracle.detectors.sql_injection import check as _ax_check_ref  # noqa: F401

from axiom.tools.transport import HttpTransport, TransportResponse
from axiom.tools.contracts import (
    ToolRequest,
    ToolResult,
    ToolType,
    ToolExecutionStatus,
    HttpSendSpec,
)
from axiom.tools import curl_adapter as _curl_adapter_mod

DETECTOR_PATH = (
    "packages/core/src/axiom/oracle/detectors/sql_injection.py"
)


def _detector_source() -> str:
    import os
    # test file is at <root>/python/tests/... ; DETECTOR_PATH is relative to <root>/python
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    return open(os.path.join(root, DETECTOR_PATH), encoding="utf-8").read()


# ---------------------------------------------------------------------------
# Offline harness: recorder of the single canonical egress
# ---------------------------------------------------------------------------
class _Recorder:
    """Captures every ToolRequest that would hit the single physical egress."""

    def __init__(self):
        self.calls = []

    def __call__(self, request: ToolRequest, scope=None) -> ToolResult:
        self.calls.append(request)
        # Deterministic offline response: a healthy, non-error page.
        body = b"<html><body>home page normal content</body></html>"
        return ToolResult.create(
            status=ToolExecutionStatus.SUCCESS,
            raw_bytes=body,
            status_code=200,
            response_headers={"Content-Type": "text/html"},
            latency_ms=1.0,
        )


class _FakeCanonicalSess:
    """A session shaped exactly like the canonical HttpTransport response path.

    ``get`` / ``post`` build a real ``ToolRequest``, record it into ``call_log``,
    and return a ``TransportResponse``-shaped object exposing ``.text`` /
    ``.status_code`` -- the only surface the detector reads. The target callable
    decides the deterministic offline response.
    """

    def __init__(self, target, call_log):
        self._target = target
        self._call_log = call_log

    def _send(self, method, url, payload_bytes=None):
        spec = HttpSendSpec(method=method, url=url, payload_bytes=payload_bytes)
        req = ToolRequest(tool_type=ToolType.CURL, spec=spec)
        self._call_log.append(req)
        resp = self._target(method, url, payload_bytes)
        body = resp.text.encode("utf-8")
        return TransportResponse(
            status_code=resp.status_code,
            text=resp.text,
            headers=resp.headers,
            raw_bytes=body,
            content_hash="",
        )

    def get(self, url, timeout=None):
        return self._send("GET", url)

    def post(self, url, data=None, timeout=None):
        return self._send("POST", url, payload_bytes=(data or None))


@pytest.fixture(autouse=True)
def _patch_canonical_egress(monkeypatch):
    """Force HttpTransport + detector to use the single recorded egress."""
    rec = _Recorder()
    monkeypatch.setattr(
        _curl_adapter_mod, "CurlToolAdapter",
        types.SimpleNamespace(execute=rec),
    )
    # HttpTransport binds CurlToolAdapter into its own namespace.
    import axiom.tools.transport as _transport_mod
    monkeypatch.setattr(_transport_mod, "CurlToolAdapter",
                        types.SimpleNamespace(execute=rec))
    return rec


# ===========================================================================
# GREEN contract tests -- the satisfiable Axiom boundary
# ===========================================================================
class TestCanonicalTransportLayer:
    """The Axiom canonical transport layer is a single, bounded egress."""

    def test_http_transport_routes_through_curl_adapter(self, monkeypatch):
        rec = _Recorder()
        import axiom.tools.transport as _transport_mod
        monkeypatch.setattr(_transport_mod.CurlToolAdapter, "execute", rec)

        t = HttpTransport(default_timeout=5)
        resp = t.request("GET", "http://offline.local/?id=1")

        assert isinstance(resp, TransportResponse)
        assert resp.status_code == 200
        # Every physical packet is a ToolRequest through the canonical egress.
        assert len(rec.calls) == 1
        assert isinstance(rec.calls[0], ToolRequest)
        assert rec.calls[0].tool_type == ToolType.CURL

    def test_single_physical_egress_is_curl_no_requests_in_transport(self):
        """transport.py must have no second egress (no requests/subprocess/socket import)."""
        import axiom.tools.transport as _transport_mod
        tree = ast.parse(_inspect_source(_transport_mod))
        imports = set()
        for n in ast.walk(tree):
            if isinstance(n, ast.Import):
                for a in n.names:
                    imports.add(a.name.split(".")[0])
            elif isinstance(n, ast.ImportFrom):
                if n.module:
                    imports.add(n.module.split(".")[0])
        assert "requests" not in imports, "canonical transport must not import requests"
        assert "subprocess" not in imports, "canonical transport delegates to CurlToolAdapter"
        assert "socket" not in imports, "canonical transport must not use socket"

    def test_canonical_transport_is_single_egress_in_source(self):
        """HttpTransport.execute path must terminate at CurlToolAdapter.execute."""
        import axiom.tools.transport as _transport_mod
        tree = ast.parse(_inspect_source(_transport_mod))
        # The only physical call site is CurlToolAdapter.execute.
        calls = [
            n for n in ast.walk(tree)
            if isinstance(n, ast.Call)
            and isinstance(n.func, ast.Attribute)
            and n.func.attr == "execute"
        ]
        assert calls, "canonical transport must drive CurlToolAdapter.execute"
        for c in calls:
            assert isinstance(c.func.value, ast.Name)
            assert c.func.value.id == "CurlToolAdapter"


class TestDetectorDrivesThroughCanonicalTransport:
    """The detector algorithm must execute purely through the canonical egress."""

    def test_union_probes_flow_through_canonical_transport(self, monkeypatch):
        from axiom.oracle.detectors.sql_injection import check as ax_check

        def union_like(call_log):
            def _target(method, url, payload_bytes, param="id"):
                # Union-specific target ONLY: must not trigger error/time/boolean
                # detectors (so the union path is the one exercised through the
                # canonical egress). Everything else is a clean 200.
                # NOTE: the probe value is URL-encoded in `url`; decode the param
                # so marker reflection is detected exactly like the parity harness.
                low = urllib.parse.unquote(url).lower()
                pl = urllib.parse.unquote(
                    urllib.parse.parse_qs(urllib.parse.urlparse(url).query).get(param, [""])[0]
                )
                lp = pl.lower()
                if "order by" in lp:
                    try:
                        n = int(re.search(r"order\s+by\s+(\d+)", lp).group(1))
                    except Exception:
                        n = 99
                    if n <= 4:
                        return _Resp(200, "<html><body>clean</body></html>")
                    return _Resp(500, "<html><body>different number of columns</body></html>")
                if "union select" in lp:
                    markers = re.findall(r"'([^']*)'", pl)
                    body = ("<html><body>res | " + "|".join(markers) + "</body></html>")
                    return _Resp(200, body)
                return _Resp(200, "<html><body>clean</body></html>")
            return _FakeCanonicalSess(_target, call_log)

        call_log = []
        sess = union_like(call_log)  # union_like already returns a _FakeCanonicalSess
        result = ax_check("http://offline.local/list.php?id=1", "id",
                          sess=sess, timeout=5.0)
        # Detector produced a real union result through the canonical egress.
        assert result["vulnerable"] is True
        assert result["type"] == "union"
        # Every probe the detector issued was a canonical ToolRequest.
        assert len(call_log) >= 12, "union probes must each go through canonical transport"
        assert all(isinstance(c, ToolRequest) for c in call_log)


# ===========================================================================
# RED contract tests -- enforce the two forbidden second-egress invariants
# (currently FAIL against the un-migrated sql_injection.py)
# ===========================================================================
class TestUnionProbesMustNotUseDetectorExecutor:
    """A4-02-B RED #1: SQLi union probes must NOT create a detector-owned executor."""

    def test_no_threadpool_executor_in_detector_source(self):
        tree = ast.parse(_detector_source())
        hits = []
        for n in ast.walk(tree):
            if isinstance(n, ast.ImportFrom) and n.module == "concurrent.futures":
                hits.append(("import", n.lineno))
            if isinstance(n, ast.Name) and n.id == "ThreadPoolExecutor":
                hits.append(("use", n.lineno))
        assert not hits, (
            "union probe path must not spawn a detector-owned executor: %s" % hits
        )

    def test_union_count_functions_do_not_spawn_executor(self):
        tree = ast.parse(_detector_source())
        forbidden_funcs = {"_count_union_columns", "_count_union_columns_null"}
        for fn in ast.walk(tree):
            if isinstance(fn, ast.FunctionDef) and fn.name in forbidden_funcs:
                body_src = ast.dump(fn)
                assert "ThreadPoolExecutor" not in body_src, (
                    "%s must not create a ThreadPoolExecutor" % fn.name
                )
                assert "concurrent.futures" not in body_src, (
                    "%s must not import concurrent.futures" % fn.name
                )


class TestNoRequestsSessionFallback:
    """A4-02-B RED #2: transport absent must NOT build a real requests.Session."""

    def test_no_requests_session_call_in_detector_source(self):
        tree = ast.parse(_detector_source())
        hits = [
            n.lineno for n in ast.walk(tree)
            if isinstance(n, ast.Call)
            and isinstance(n.func, ast.Attribute)
            and n.func.attr == "Session"
            and isinstance(n.func.value, ast.Name)
            and n.func.value.id == "requests"
        ]
        assert not hits, (
            "detector must not call requests.Session() as fallback: %s" % hits
        )

    def test_no_session_created_when_transport_absent(self):
        """With sess=None, the detector must NOT instantiate requests.Session()."""
        from axiom.oracle.detectors import sql_injection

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
        original = sql_injection.requests
        sql_injection.requests = fake_requests
        try:
            result = sql_injection.check(
                "http://offline.local/?id=1", "id", sess=None, timeout=5.0
            )
        finally:
            sql_injection.requests = original

        assert created["count"] == 0, (
            "transport absent must not create a requests.Session (got %d)"
            % created["count"]
        )
        assert result["vulnerable"] is False


class TestTransportAbsentFailClosedWithNoOp:
    """When requests is truly absent, the detector must fail closed via NoOp."""

    def test_noop_path_without_requests_library(self):
        from axiom.oracle.detectors import sql_injection

        original = sql_injection.requests
        sql_injection.requests = None  # simulate requests unavailable
        try:
            result = sql_injection.check(
                "http://offline.local/?id=1", "id", sess=None, timeout=5.0
            )
        finally:
            sql_injection.requests = original

        # NoOpSession.get/post raise; the detector must fail closed, not crash,
        # and must not open any network socket.
        assert result["vulnerable"] is False
        assert result["type"] is None


# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------
class _Resp:
    def __init__(self, status, text):
        self.status_code = status
        self.text = text
        self.headers = {"Content-Type": "text/html"}


def _inspect_source(mod) -> str:
    return open(mod.__file__, encoding="utf-8").read()
