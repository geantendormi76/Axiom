# -*- coding: utf-8 -*-
"""
A4-BATCH19: Aimy CORS Scanner -> Axiom canonical HttpTransport
Contract & Boundary Parity Tests.
"""
from axiom.oracle.detectors.sql_injection import check as _sql_check_ref  # noqa: F401

import ast
import inspect
import pytest
from _detector_migration_common import (
    _imports, _has_call_attr, _FakeCanonicalSess, ExpectedRed
)

MODULE = "axiom.oracle.detectors.cors_scanner"
PINNED_SHA256 = "4d9b8b3f5900c4f3617b2963e7fded67680ee9fdc07f767f3e74c29a70c965f1"

def _require():
    try:
        import importlib
        return importlib.import_module(MODULE)
    except Exception as exc:
        raise ExpectedRed(f"Module {MODULE} not yet migrated: {exc}")

def test_01_canonical_destination_module_exists():
    """[cors-entry-01] 模块必须存在于 axiom.oracle.detectors.cors_scanner"""
    _require()

def test_02_canonical_entrypoint_signature():
    """[cors-entry-02] check(url, param=None, sess=None, timeout=10.0) 必须支持注入 sess"""
    mod = _require()
    sig = inspect.signature(mod.check)
    assert "sess" in sig.parameters

def test_03_ast_no_requests_session_fallback():
    """[cors-net-01] 源码中严禁调用 requests.Session() 构造第二执行器"""
    mod = _require()
    tree = ast.parse(inspect.getsource(mod))
    hits = _has_call_attr(tree, "Session", parent_id="requests")
    assert len(hits) == 0, "禁止裸调用 requests.Session()"

def test_04_transport_absent_fails_closed():
    """[cors-net-02] sess=None 时必须安全失败闭合，严禁向外网静默出网"""
    mod = _require()
    res = mod.check("http://offline.local", sess=None)
    assert res.get("vulnerable") is False

def test_05_behavioral_detects_wildcard_cors():
    """[cors-beh-01] 探测到宽松 CORS 时返回研究信号，经由标准 ToolRequest 发包"""
    mod = _require()
    call_log = []
    def _target(m, u, p):
        class _R:
            status_code = 200
            headers = {"Access-Control-Allow-Origin": "*"}
            text = "ok"
        return _R()
    sess = _FakeCanonicalSess(call_log, _target)
    res = mod.check("http://offline.local", sess=sess)
    assert res.get("vulnerable") is True
    assert len(call_log) > 0
