# -*- coding: utf-8 -*-
"""
A4-BATCH21: Aimy WAF Bypass -> Axiom canonical Payloads layer
Contract & Functional Tests.
"""
from axiom.oracle.detectors.sql_injection import check as _sql_check_ref  # noqa: F401

import ast
import inspect
import pytest
from _detector_migration_common import (
    _imports, _has_call_attr, _FakeCanonicalSess, ExpectedRed
)

MODULE = "axiom.oracle.payloads.waf_bypass"
PINNED_SHA256 = "dc40b9b4af77beeb433ba2c2aa643350ff17d210cb5d389af72faaa2402efe63"

def _require():
    try:
        import importlib
        return importlib.import_module(MODULE)
    except Exception as exc:
        raise ExpectedRed(f"Module {MODULE} not yet migrated: {exc}")

def test_01_canonical_destination_module_exists():
    """[waf-entry-01] 模块必须存在于 axiom.oracle.payloads.waf_bypass"""
    _require()

def test_02_exports_classes_and_functions():
    """[waf-entry-02] 必须导出 BypassEncoder、HTTPBypass、fingerprint_waf 与 check"""
    mod = _require()
    assert hasattr(mod, "BypassEncoder")
    assert hasattr(mod, "HTTPBypass")
    assert hasattr(mod, "fingerprint_waf")
    assert hasattr(mod, "classify_block")
    assert hasattr(mod, "is_blocked")
    assert hasattr(mod, "generate_bypasses")
    assert hasattr(mod, "check")

def test_03_zero_requests_session_fallback():
    """[waf-net-01] 严禁在模块内创建 requests.Session() 自建第二执行器"""
    mod = _require()
    tree = ast.parse(inspect.getsource(mod))
    hits = _has_call_attr(tree, "Session", parent_id="requests")
    assert len(hits) == 0, "禁止裸调用 requests.Session()"

def test_04_transport_absent_fails_closed():
    """[waf-net-02] 未提供会话时必须安全失败闭合，返回空/安全状态"""
    mod = _require()
    res = mod.check("http://offline.local", sess=None)
    assert isinstance(res, dict)
    assert "waf" in res
    assert "bypasses" in res

def test_05_behavioral_encoder_and_fingerprint():
    """[waf-beh-01] 编码器纯函数变异与 WAF 指纹识别验证"""
    mod = _require()
    # 1. 验证纯编码器
    encoded = mod.BypassEncoder.url_encode("1' OR '1'='1")
    assert "%" in encoded
    # 2. 验证指纹探测经由注入的规范会话发包
    call_log = []
    def _target(m, u, p):
        class _R:
            status_code = 200
            headers = {"Server": "cloudflare", "cf-ray": "123456789"}
            text = "Error 403: Cloudflare security check"
        return _R()
    sess = _FakeCanonicalSess(call_log, _target)
    waf_detected = mod.fingerprint_waf("http://offline.local", sess=sess)
    assert isinstance(waf_detected, dict)
    assert waf_detected.get("detected") is True
    assert waf_detected.get("name") == "cloudflare"
    assert len(call_log) > 0
