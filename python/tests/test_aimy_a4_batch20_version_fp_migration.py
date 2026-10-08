# -*- coding: utf-8 -*-
"""
A4-BATCH20: Aimy Version Fingerprint -> Axiom canonical Recon layer
Contract & Functional Tests.
"""
from axiom.oracle.detectors.sql_injection import check as _sql_check_ref  # noqa: F401

import ast
import inspect
import pytest
from _detector_migration_common import (
    _imports, _has_call_attr, _FakeCanonicalSess, ExpectedRed
)

MODULE = "axiom.recon.fingerprints.version_fingerprint"
PINNED_SHA256 = "76cd0db48000b1568eea3d4e5e4f6dceae0cd83ba2f896bf7f45e5fcf863a869"

def _require():
    try:
        import importlib
        return importlib.import_module(MODULE)
    except Exception as exc:
        raise ExpectedRed(f"Module {MODULE} not yet migrated: {exc}")

def test_01_canonical_destination_module_exists():
    """[ver-entry-01] 模块必须存在于 axiom.recon.fingerprints.version_fingerprint"""
    _require()

def test_02_exports_classes_and_functions():
    """[ver-entry-02] 必须导出 VersionInfo、VersionFingerprint 与 fingerprint_target"""
    mod = _require()
    assert hasattr(mod, "VersionInfo")
    assert hasattr(mod, "VersionFingerprint")
    assert hasattr(mod, "fingerprint_target")

def test_03_zero_requests_session_fallback():
    """[ver-net-01] 严禁调用 requests.Session() 自建执行器"""
    mod = _require()
    tree = ast.parse(inspect.getsource(mod))
    hits = _has_call_attr(tree, "Session", parent_id="requests")
    assert len(hits) == 0, "禁止裸调用 requests.Session()"

def test_04_behavioral_header_extraction():
    """[ver-beh-01] 纯内存解析 HTTP 响应头提取 Apache 与 PHP 版本"""
    mod = _require()
    fp = mod.VersionFingerprint()
    res = fp.extract_from_headers({"Server": "Apache/2.4.41", "X-Powered-By": "PHP/7.4.3"})
    products = {v.product: v.version for v in res}
    assert products.get("apache") == "2.4.41"
    assert products.get("php") == "7.4.3"

def test_05_behavioral_fingerprint_target_canonical_transport():
    """[ver-beh-02] fingerprint_target 必须经由注入的规范会话发包"""
    mod = _require()
    call_log = []
    def _target(m, u, p):
        class _R:
            status_code = 200
            headers = {"Server": "nginx/1.18.0"}
            text = "Welcome to nginx!"
        return _R()
    sess = _FakeCanonicalSess(call_log, _target)
    summary = mod.fingerprint_target("http://offline.local", sess=sess)
    assert summary.get("total_versions", 0) >= 1
    assert len(call_log) > 0
