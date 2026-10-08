# -*- coding: utf-8 -*-
"""
A4-BATCH20: Aimy IDOR Scanner -> Axiom canonical Oracle layer
Contract & Functional Tests.
"""
from axiom.oracle.detectors.sql_injection import check as _sql_check_ref  # noqa: F401

import ast
import inspect
import pytest
from _detector_migration_common import (
    _imports, _has_call_attr, _FakeCanonicalSess, ExpectedRed
)

MODULE = "axiom.oracle.idor_scanner"
PINNED_SHA256 = "4358ae1c153b8021ec00609a3104a164ff4eb1e5104f0895bc8f347397dbe60e"

def _require():
    try:
        import importlib
        return importlib.import_module(MODULE)
    except Exception as exc:
        raise ExpectedRed(f"Module {MODULE} not yet migrated: {exc}")

def test_01_canonical_destination_module_exists():
    """[idor-entry-01] 模块必须存在于 axiom.oracle.idor_scanner"""
    _require()

def test_02_exports_functions():
    """[idor-entry-02] 必须导出 check、check_unauthorized、_fill_template 与 _looks_like_data"""
    mod = _require()
    assert hasattr(mod, "check")
    assert hasattr(mod, "check_unauthorized")
    assert hasattr(mod, "_fill_template")
    assert hasattr(mod, "_looks_like_data")

def test_03_zero_requests_session_fallback():
    """[idor-net-01] 严禁在模块内创建 requests.Session() 或调用 make_session"""
    mod = _require()
    tree = ast.parse(inspect.getsource(mod))
    hits = _has_call_attr(tree, "Session", parent_id="requests")
    assert len(hits) == 0, "禁止裸调用 requests.Session()"
    src = inspect.getsource(mod)
    assert "make_session" not in src

def test_04_transport_absent_fails_closed():
    """[idor-net-02] 未提供会话时必须安全失败闭合，严禁向外网出网"""
    mod = _require()
    res = mod.check("http://offline.local/api/user/{id}", my_id="1001", other_id="1002", sess_a=None)
    assert res.get("vulnerable") is False

def test_05_behavioral_detects_horizontal_idor():
    """[idor-beh-01] 双会话横向越权探测，命中敏感回显时产出研究信号"""
    mod = _require()
    call_log = []
    def _target(m, u, p):
        class _R:
            status_code = 200
            headers = {}
            text = '{"user_id": 1002, "balance": 99999, "profile": "VIP"}' if "1002" in u else '{"user_id": 1001, "balance": 50}'
        return _R()
    sess_a = _FakeCanonicalSess(call_log, _target)
    res = mod.check("http://offline.local/api/user/{id}", my_id="1001", other_id="1002", sess_a=sess_a)
    assert res.get("vulnerable") is True
    assert len(call_log) >= 2
