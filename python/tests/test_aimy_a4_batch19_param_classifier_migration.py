# -*- coding: utf-8 -*-
"""
A4-BATCH19: Aimy Parameter Classifier -> Axiom canonical Oracle layer
Contract & Functional Tests.
"""
from axiom.oracle.detectors.sql_injection import check as _sql_check_ref  # noqa: F401

import pytest
from _detector_migration_common import ExpectedRed

MODULE = "axiom.oracle.param_classifier"
PINNED_SHA256 = "4377b2b7aa3085745257592d9106362c33c28133102f19419f54beb158750dee"

def _require():
    try:
        import importlib
        return importlib.import_module(MODULE)
    except Exception as exc:
        raise ExpectedRed(f"Module {MODULE} not yet migrated: {exc}")

def test_01_canonical_destination_module_exists():
    """[param-entry-01] 模块必须存在于 axiom.oracle.param_classifier"""
    _require()

def test_02_exports_param_classifier_and_profile():
    """[param-entry-02] 必须导出 ParamClassifier 与 ParameterProfile"""
    mod = _require()
    assert hasattr(mod, "ParamClassifier")
    assert hasattr(mod, "ParameterProfile")

def test_03_zero_network_io():
    """[param-purity-01] 纯内存逻辑，严禁导入 requests 或 socket"""
    import inspect, ast
    mod = _require()
    tree = ast.parse(inspect.getsource(mod))
    from _detector_migration_common import _imports
    imps = _imports(tree)
    assert "requests" not in imps
    assert "socket" not in imps

def test_04_classification_semantics():
    """[param-beh-01] 精确推演 identifier、filter 与 auth 角色"""
    mod = _require()
    clf = mod.ParamClassifier()
    p_id = clf.classify("user_id", "1001")
    assert p_id.role == "identifier"
    assert "idor" in p_id.attack_surfaces
    p_q = clf.classify("q", "search_term")
    assert p_q.role == "filter"
    assert "sqli" in p_q.attack_surfaces
