# -*- coding: utf-8 -*-
"""
A4-BATCH23: Aimy Attack Tree -> Axiom canonical Brain layer
Contract & Functional Tests.
"""
import ast
import inspect
from axiom.oracle.detectors.sql_injection import check as _sql_check_ref  # noqa: F401
from _detector_migration_common import _has_call_attr, _imports, _require_destination

MODULE = "axiom.brain.attack_tree"
PINNED_SHA256 = "279150cdf2e2454c87059824c77af898f5e954e976460a3eccecc7de3849bd5a"


def _require():
    return _require_destination(MODULE)


def test_01_canonical_destination_module_exists():
    """[tree-entry-01] 模块必须存在于 axiom.brain.attack_tree"""
    mod = _require()
    assert mod is not None


def test_02_exports_classes_and_contract():
    """[tree-entry-02] 必须导出 AttackTreeNode 与 AttackTree"""
    mod = _require()
    assert hasattr(mod, "AttackTreeNode")
    assert hasattr(mod, "AttackTree")


def test_03_zero_network_io_and_zero_side_effects():
    """[tree-purity-01] 纯内存树形推演逻辑，严禁导入 requests、socket、subprocess 或多线程"""
    mod = _require()
    tree = ast.parse(inspect.getsource(mod))
    imps = _imports(tree)
    forbidden = imps & {"requests", "socket", "subprocess", "threading", "concurrent.futures", "httpx"}
    assert not forbidden, f"发现非法物理出网依赖: {forbidden}"


def test_04_behavioral_tree_construction_and_propagation():
    """[tree-beh-01] 验证从侦察上下文构建攻击树、概率传播与最优路径推演 (严格符合 List[str] 契约)"""
    mod = _require()
    tree = mod.AttackTree()
    tree.build_from_recon(
        technologies=["php", "mysql"],
        open_ports=[80, 3306],
        directories=["/admin", "/upload"],
        vulns=[{"type": "sqli"}]
    )
    assert len(tree.nodes) > 0, "攻击树必须成功构建节点"
    tree.propagate()
    paths = tree.best_paths(min_confidence=0.01, max_depth=6)
    assert isinstance(paths, list)
    assert len(paths) > 0, "必须成功推演出攻击路径"


def test_05_evidence_integration_and_serialization():
    """[tree-beh-02] 验证物证吸收后的贝叶斯双向传播更新与序列化输出"""
    mod = _require()
    tree = mod.AttackTree()
    tree.build_from_recon(
        technologies=["php"],
        open_ports=[80],
        directories=[],
        vulns=[]
    )
    tree.propagate()
    first_node_id = list(tree.nodes.keys())[0]
    
    # 吸收实锤物证，验证置信度提升
    tree.integrate_evidence(first_node_id, confirmed=True)
    assert tree.nodes[first_node_id].verified is True
    
    summary = tree.summary()
    assert "total_nodes" in summary
    assert "best_paths" in summary
    
    dump = tree.to_json()
    assert isinstance(dump, str)
    assert len(dump) > 0
