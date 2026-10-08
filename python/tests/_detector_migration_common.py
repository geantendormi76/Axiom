# -*- coding: utf-8 -*-
"""
Shared harness for the A4-NEXT batch18 detector migrations (nosqli / ssti /
deserialization / lfi). Mirrors the A4-NEXT3 CMDi atomic migration-contract
test (``test_aimy_a4_next3_cmdi_migration.py``) but factorises the offline
canonical-transport harness and AST helpers so each detector's test file stays
focused on its own detection contract.

OFFLINE GUARANTEE
-----------------
No real network egress. Every injected transport is an in-memory harness shaped
like the canonical ``HttpTransport`` response path (records ``ToolRequest``).
Real network primitives (``socket`` / ``subprocess`` / ``requests.Session`` /
``threading.Thread``) are spied on and must never be touched by a detector.
"""
from __future__ import annotations

import ast
import importlib
import inspect
import types

from axiom.tools.transport import HttpTransport, TransportResponse  # noqa: F401
from axiom.tools.contracts import (  # noqa: F401
    ToolRequest,
    ToolResult,
    ToolType,
    ToolExecutionStatus,
    HttpSendSpec,
)


# ===========================================================================
# Red classification marker
# ===========================================================================
class ExpectedRed(AssertionError):
    """A clause that is *expected* to fail against the un-migrated source /
    not-yet-migrated canonical destination."""


def _expect_true(cond, clause, msg):
    if not cond:
        raise AssertionError("[%s] %s" % (clause, msg))


def _expect_red(cond, clause, msg):
    if not cond:
        raise ExpectedRed("[%s] %s" % (clause, msg))


def _require_destination(modname: str):
    """Import the migrated destination module; raise ExpectedRed if absent."""
    try:
        return importlib.import_module(modname)
    except Exception as exc:  # pragma: no cover - exercised on both sides
        raise ExpectedRed(
            "[entry] canonical destination %s is not importable yet "
            "(pre-migration): %r" % (modname, exc)
        )


# ===========================================================================
# Offline canonical transport harness (records ToolRequest; deterministic body)
# ===========================================================================
class _Resp:
    def __init__(self, status, text):
        self.status_code = status
        self.text = text
        self.headers = {"Content-Type": "text/html"}


class _FakeCanonicalSess:
    """Records every send as a canonical ToolRequest and returns deterministic
    offline responses. Mirrors the A4-02 execution-boundary harness.

    Supports the union of the migrated detectors' call shapes:
      * ``get(url, timeout=None, **kwargs)``
      * ``post(url, data=None, json=None, timeout=None, **kwargs)``
      * ``options(url, timeout=None, **kwargs)``

    ``target`` is ``callable(method, url, kwargs) -> _Resp`` where ``kwargs``
    carries ``data`` / ``json`` / ``cookies`` / ``params`` / ``headers`` so a
    detector's real probe can be reflected / emulated offline.
    """

    def __init__(self, call_log, target):
        self._call_log = call_log
        self._target = target

    def _record(self, method, url, kwargs):
        kwargs = kwargs or {}
        payload_bytes = kwargs.get("data")
        if payload_bytes is None and "json" in kwargs:
            payload_bytes = kwargs.get("json")
        spec = HttpSendSpec(method=method, url=url, payload_bytes=payload_bytes)
        req = ToolRequest(tool_type=ToolType.CURL, spec=spec)
        self._call_log.append(req)
        return self._target(method, url, kwargs)

    def get(self, url, timeout=None, **kwargs):
        return self._record("GET", url, kwargs)

    def post(self, url, data=None, json=None, timeout=None, **kwargs):
        merged = dict(kwargs or {})
        merged["data"] = data
        merged["json"] = json
        return self._record("POST", url, merged)

    def options(self, url, timeout=None, **kwargs):
        return self._record("OPTIONS", url, kwargs)


# ===========================================================================
# AST helpers over a source string.
# ===========================================================================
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


def _class_names(tree):
    return {n.name for n in ast.walk(tree) if isinstance(n, ast.ClassDef)}


def _migrated_tree(require):
    mod = require()
    return ast.parse(inspect.getsource(mod))
