# -*- coding: utf-8 -*-
"""
A4-BATCH20: Aimy CMS Fingerprint -> Axiom canonical Recon layer
Contract & Functional Tests.
"""
from axiom.oracle.detectors.sql_injection import check as _sql_check_ref  # noqa: F401

import ast
import inspect
import pytest
from _detector_migration_common import (
    _imports, _has_call_attr, _FakeCanonicalSess, ExpectedRed
)

MODULE = "axiom.recon.fingerprints.cms_fingerprint"
PINNED_SHA256 = "77342f0de8c736dd3a980777ecba04ef2cf25490f1fe2d80c79cc5c6c61f8c32"

def _require():
    try:
        import importlib
        return importlib.import_module(MODULE)
    except Exception as exc:
        raise ExpectedRed(f"Module {MODULE} not yet migrated: {exc}")

def test_01_canonical_destination_module_exists():
    """[cms-entry-01] 模块必须存在于 axiom.recon.fingerprints.cms_fingerprint"""
    _require()

def test_02_exports_functions_and_dictionaries():
    """[cms-entry-02] 必须导出 fingerprint、check_batch、_PRODUCTS 与 _FP_PATHS"""
    mod = _require()
    assert hasattr(mod, "fingerprint")
    assert hasattr(mod, "check_batch")
    assert hasattr(mod, "_PRODUCTS")
    assert hasattr(mod, "_FP_PATHS")

def test_03_zero_requests_session_fallback():
    """[cms-net-01] 严禁在模块内创建 requests.Session() 或调用 make_session"""
    mod = _require()
    tree = ast.parse(inspect.getsource(mod))
    hits = _has_call_attr(tree, "Session", parent_id="requests")
    assert len(hits) == 0, "禁止裸调用 requests.Session()"
    src = inspect.getsource(mod)
    assert "make_session" not in src

def test_04_transport_absent_fails_closed():
    """[cms-net-02] 未提供会话时必须安全失败闭合，返回置信度为 0"""
    mod = _require()
    res = mod.fingerprint("http://offline.local", sess=None)
    assert res.get("confidence") == 0.0

def test_05_behavioral_detects_wordpress_fingerprint():
    """[cms-beh-01] 探测到 wp-content 与 WordPress 正则时确立 CMS 指纹"""
    mod = _require()
    call_log = []
    def _target(m, u, p):
        class _R:
            status_code = 200
            headers = {}
            text = '<html><head><link rel="stylesheet" href="/wp-content/themes/twentytwenty/style.css"></head><body>WordPress 6.2</body></html>'
        return _R()
    sess = _FakeCanonicalSess(call_log, _target)
    res = mod.fingerprint("http://offline.local", sess=sess)
    assert res.get("cms") == "WordPress"
    assert res.get("version") == "6.2"
    assert len(call_log) > 0
