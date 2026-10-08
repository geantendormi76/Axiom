# -*- coding: utf-8 -*-
"""
A4-BATCH19: Aimy Auth Bypass -> Axiom canonical Oracle layer
Contract & Boundary Tests.
"""
from axiom.oracle.detectors.sql_injection import check as _sql_check_ref  # noqa: F401

import ast
import inspect
import pytest
from _detector_migration_common import (
    _imports, _has_call_attr, _FakeCanonicalSess, ExpectedRed
)

MODULE = "axiom.oracle.auth_bypass"
PINNED_SHA256 = "b55fb6453a5b456ff4238191f56e5debab7247c91548c316496364f4587acce5"

def _require():
    try:
        import importlib
        return importlib.import_module(MODULE)
    except Exception as exc:
        raise ExpectedRed(f"Module {MODULE} not yet migrated: {exc}")

def test_01_canonical_destination_module_exists():
    """[bypass-entry-01] 模块必须存在于 axiom.oracle.auth_bypass"""
    _require()

def test_02_ast_no_requests_session_fallback():
    """[bypass-net-01] 严禁在模块内创建 requests.Session() 实例"""
    mod = _require()
    tree = ast.parse(inspect.getsource(mod))
    hits = _has_call_attr(tree, "Session", parent_id="requests")
    assert len(hits) == 0, "严禁私建 Session 第二执行器"

def test_03_ast_no_isolated_cookie_session_leak():
    """[bypass-net-02] 严禁在 check_cookie_tamper 内部私设 _req.Session() 走私出网"""
    mod = _require()
    src = inspect.getsource(mod)
    assert "_req.Session()" not in src
    assert "sess_copy = _req.Session()" not in src

def test_04_transport_absent_fails_closed():
    """[bypass-net-03] sess=None 时失败闭合，返回安全状态"""
    mod = _require()
    res = mod.check("http://offline.local", sess=None)
    assert res.get("vulnerable") is False

def test_05_behavioral_detects_path_bypass():
    """[bypass-beh-01] 探测到 403 绕过时产出研究信号，经由统一 ToolRequest 发包"""
    mod = _require()
    call_log = []
    def _target(m, u, p):
        class _R:
            status_code = 200
            text = "Welcome to Admin Dashboard"
            headers = {}
            url = u
        return _R()
    sess = _FakeCanonicalSess(call_log, _target)
    res = mod.check("http://offline.local/admin", sess=sess)
    assert res.get("vulnerable") is True
    assert len(call_log) > 0
