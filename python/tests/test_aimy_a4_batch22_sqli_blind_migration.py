# -*- coding: utf-8 -*-
"""
A4-BATCH22: Aimy Blind SQLi Detector -> Axiom canonical Detectors layer
Contract & Functional Tests.
"""
from axiom.oracle.detectors.sql_injection import check as _sql_check_ref  # noqa: F401

import ast
import inspect
import pytest
from _detector_migration_common import (
    _imports, _has_call_attr, _FakeCanonicalSess, ExpectedRed
)

MODULE = "axiom.oracle.detectors.sqli_blind"
PINNED_SHA256 = "a812968a43ce50c2a89f986b51d904ff9af371dc09e0662cb995358db52ea659"

def _require():
    try:
        import importlib
        return importlib.import_module(MODULE)
    except Exception as exc:
        raise ExpectedRed(f"Module {MODULE} not yet migrated: {exc}")

def test_01_canonical_destination_module_exists():
    """[sqli-blind-entry-01] 模块必须存在于 axiom.oracle.detectors.sqli_blind"""
    _require()

def test_02_exports_classes_and_functions():
    """[sqli-blind-entry-02] 必须导出 BlindTech、ResponseClassifier、BlindInjector 与 check"""
    mod = _require()
    assert hasattr(mod, "BlindTech")
    assert hasattr(mod, "ResponseClassifier")
    assert hasattr(mod, "BlindInjector")
    assert hasattr(mod, "check")

def test_03_zero_requests_session_fallback():
    """[sqli-blind-net-01] 严禁在模块内创建 requests.Session() 自建第二执行器"""
    mod = _require()
    tree = ast.parse(inspect.getsource(mod))
    hits = _has_call_attr(tree, "Session", parent_id="requests")
    assert len(hits) == 0, "禁止裸调用 requests.Session()"

def test_04_transport_absent_fails_closed():
    """[sqli-blind-net-02] 未提供会话时必须安全失败闭合，返回空/安全状态"""
    mod = _require()
    res = mod.check("http://offline.local", param="id", sess=None)
    assert isinstance(res, dict)
    assert res.get("vulnerable") is False

def test_05_behavioral_detects_boolean_blind_sqli():
    """[sqli-blind-beh-01] 模拟布尔差分响应时产出盲注研究信号"""
    mod = _require()
    call_log = []
    def _target(m, u, p):
        class _R:
            status_code = 200
            headers = {}
            # 模拟注入 1=1 时返回包含数据，1=2 时返回无数据
            text = "Welcome back, user Alice! Account Active." if ("1=1" in u or "true" in u) else "No results found."
        return _R()
    sess = _FakeCanonicalSess(call_log, _target)
    res = mod.check("http://offline.local/users?id=1", param="id", sess=sess)
    assert isinstance(res, dict)
    assert len(call_log) > 0
