# -*- coding: utf-8 -*-
"""
A4-BATCH22: Aimy SSRF Detector -> Axiom canonical Detectors layer
Contract & Functional Tests.
"""
from axiom.oracle.detectors.sql_injection import check as _sql_check_ref  # noqa: F401

import ast
import inspect
import pytest
from _detector_migration_common import (
    _imports, _has_call_attr, _FakeCanonicalSess, ExpectedRed
)

MODULE = "axiom.oracle.detectors.ssrf_detector"
PINNED_SHA256 = "3c3dcdc6b83c2061e4316a8c2947f5912ff95b800b19faab48bb224daa7a557d"

def _require():
    try:
        import importlib
        return importlib.import_module(MODULE)
    except Exception as exc:
        raise ExpectedRed(f"Module {MODULE} not yet migrated: {exc}")

def test_01_canonical_destination_module_exists():
    """[ssrf-entry-01] 模块必须存在于 axiom.oracle.detectors.ssrf_detector"""
    _require()

def test_02_exports_functions_and_constants():
    """[ssrf-entry-02] 必须导出 check 函数与核心探测常量"""
    mod = _require()
    assert hasattr(mod, "check")
    assert hasattr(mod, "SSRF_EVIDENCE_PATTERNS")
    assert hasattr(mod, "SSRF_URLS")

def test_03_zero_requests_session_fallback():
    """[ssrf-net-01] 严禁在模块内创建 requests.Session() 自建第二执行器"""
    mod = _require()
    tree = ast.parse(inspect.getsource(mod))
    hits = _has_call_attr(tree, "Session", parent_id="requests")
    assert len(hits) == 0, "禁止裸调用 requests.Session()"

def test_04_transport_absent_fails_closed():
    """[ssrf-net-02] 未提供会话时必须安全失败闭合，返回安全状态"""
    mod = _require()
    res = mod.check("http://offline.local", param="url", sess=None)
    assert isinstance(res, dict)
    assert res.get("vulnerable") is False

def test_05_behavioral_detects_cloud_metadata_ssrf():
    """[ssrf-beh-01] 模拟云元数据 (AWS 169.254.169.254) 回显时产出研究信号"""
    mod = _require()
    call_log = []
    def _target(m, u, p):
        class _R:
            status_code = 200
            headers = {}
            text = "ami-id\ninstance-id\ninstance-type\nlocal-ipv4\nsecurity-credentials/"
        return _R()
    sess = _FakeCanonicalSess(call_log, _target)
    res = mod.check("http://offline.local/preview", param="url", sess=sess)
    assert isinstance(res, dict)
    assert res.get("vulnerable") is True
    assert len(call_log) > 0
