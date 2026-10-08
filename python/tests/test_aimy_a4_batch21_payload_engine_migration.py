# -*- coding: utf-8 -*-
"""
A4-BATCH21: Aimy Payload Engine -> Axiom canonical Payloads layer
Contract & Functional Tests.
"""
from axiom.oracle.detectors.sql_injection import check as _sql_check_ref  # noqa: F401

import ast
import inspect
import pytest
from _detector_migration_common import (
    _imports, ExpectedRed
)

MODULE = "axiom.oracle.payloads.payload_engine"
PINNED_SHA256 = "2087651c76d253792dc393cb5d635c4174055d5c54118b47e95dba99e90d0690"

def _require():
    try:
        import importlib
        return importlib.import_module(MODULE)
    except Exception as exc:
        raise ExpectedRed(f"Module {MODULE} not yet migrated: {exc}")

def test_01_canonical_destination_module_exists():
    """[pe-entry-01] 模块必须存在于 axiom.oracle.payloads.payload_engine"""
    _require()

def test_02_exports_generation_api():
    """[pe-entry-02] 必须导出核心载荷生成与变异函数"""
    mod = _require()
    assert hasattr(mod, "generate")
    assert hasattr(mod, "generate_for_dbms")
    assert hasattr(mod, "generate_sqli_error")
    assert hasattr(mod, "generate_sqli_boolean")
    assert hasattr(mod, "generate_sqli_time")
    assert hasattr(mod, "render_oob_payload")

def test_03_zero_network_io():
    """[pe-purity-01] 纯内存/数据文件逻辑，严禁调用 requests 或 socket"""
    mod = _require()
    tree = ast.parse(inspect.getsource(mod))
    imps = _imports(tree)
    assert "requests" not in imps
    assert "socket" not in imps

def test_04_behavioral_generate_sqli_error():
    """[pe-beh-01] generate_sqli_error 必须返回非空载荷列表 (str 或 dict)"""
    mod = _require()
    payloads = mod.generate_sqli_error("numeric")
    assert isinstance(payloads, list)
    assert len(payloads) > 0
    assert all(isinstance(p, (str, dict)) for p in payloads)

def test_05_behavioral_render_oob_payload():
    """[pe-beh-02] render_oob_payload 准确替换 oob_domain 与 oob_url"""
    mod = _require()
    tpl = "; nslookup {{oob_domain}}"
    rendered = mod.render_oob_payload(tpl, "test.oob.domain", "http://test.oob.domain")
    assert rendered == "; nslookup test.oob.domain"
