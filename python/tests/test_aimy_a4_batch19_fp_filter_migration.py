# -*- coding: utf-8 -*-
"""
A4-BATCH19: Aimy False Positive Filter -> Axiom canonical Gates layer
Contract & Functional Tests.
"""
from axiom.oracle.detectors.sql_injection import check as _sql_check_ref  # noqa: F401

import pytest
from _detector_migration_common import ExpectedRed

MODULE = "axiom.gates.false_positive_filter"
PINNED_SHA256 = "28ee8f62c56cb5c920189983df97a7bdd1e8de71844007116ef91f24167141f8"

def _require():
    try:
        import importlib
        return importlib.import_module(MODULE)
    except Exception as exc:
        raise ExpectedRed(f"Module {MODULE} not yet migrated: {exc}")

def test_01_canonical_destination_module_exists():
    """[fp-entry-01] 模块必须存在于 axiom.gates.false_positive_filter"""
    _require()

def test_02_exports_filter_class_and_helpers():
    """[fp-entry-02] 必须导出 FalsePositiveFilter 与辅助函数"""
    mod = _require()
    assert hasattr(mod, "FalsePositiveFilter")
    assert hasattr(mod, "filter_results")

def test_03_no_external_engine_config_dependency():
    """[fp-purity-01] 消除对外部 engine.config 的硬编码依赖"""
    import inspect, ast
    mod = _require()
    tree = ast.parse(inspect.getsource(mod))
    from _detector_migration_common import _imports
    imps = _imports(tree)
    assert not any("engine.config" in imp for imp in imps)

def test_04_filters_generic_error_page():
    """[fp-beh-01] 自动识破 404/500 等误报页面并执行过滤"""
    mod = _require()
    fpf = mod.FalsePositiveFilter()
    candidate = {
        "vulnerable": True,
        "confidence_score": 0.8,
        "evidence": ["e1", "e2"],
        "response_text": "<html><title>404 Not Found</title><body>The requested URL was not found</body></html>"
    }
    filtered = fpf.filter_single(candidate)
    assert filtered.get("filtered") is True
    assert filtered.get("vulnerable") is False
