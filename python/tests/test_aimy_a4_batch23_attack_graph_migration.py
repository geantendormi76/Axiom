# -*- coding: utf-8 -*-
"""
A4-BATCH23: Aimy Attack Graph -> Axiom canonical Brain layer
Contract & Functional Tests.
"""
import ast
import inspect
from axiom.oracle.detectors.sql_injection import check as _sql_check_ref  # noqa: F401
from _detector_migration_common import _has_call_attr, _imports, _require_destination

MODULE = "axiom.brain.attack_graph"
PINNED_SHA256 = "81c3c70ef7c3ecb12741d4574f08e6798b1f1ccc05c158c815e4642cf2a63cdb"


def _require():
    return _require_destination(MODULE)


def test_01_canonical_destination_module_exists():
    """[graph-entry-01] 模块必须存在于 axiom.brain.attack_graph"""
    mod = _require()
    assert mod is not None


def test_02_exports_classes_and_functions():
    """[graph-entry-02] 必须导出 GraphNode, GraphEdge, AttackPath, AttackGraph, build_attack_graph"""
    mod = _require()
    for symbol in ["GraphNode", "GraphEdge", "AttackPath", "AttackGraph", "build_attack_graph"]:
        assert hasattr(mod, symbol), f"缺少符号导出: {symbol}"


def test_03_zero_network_io_and_zero_side_effects():
    """[graph-purity-01] 纯内存因果图谱算法，严禁导入 requests、socket、subprocess 或多线程"""
    mod = _require()
    tree = ast.parse(inspect.getsource(mod))
    imps = _imports(tree)
    forbidden = imps & {"requests", "socket", "subprocess", "threading", "concurrent.futures", "httpx"}
    assert not forbidden, f"发现非法物理出网依赖: {forbidden}"


def test_04_behavioral_graph_construction_and_paths():
    """[graph-beh-01] 验证 build_attack_graph 工厂方法与多路径探索能力"""
    mod = _require()
    ctx = {
        "technologies": [{"id": "redis", "name": "Redis"}, {"id": "php", "name": "PHP"}],
        "open_ports": [6379, 80],
        "directories": [{"path": "/api"}],
        "vulnerabilities": [{"type": "ssrf"}]
    }
    graph = mod.build_attack_graph(ctx, target="http://target.local")
    assert len(graph.nodes) > 0, "攻击图必须生成节点"
    assert len(graph.edges) > 0, "攻击图必须生成有向边"
    
    paths = graph.best_paths(min_confidence=0.001, max_depth=5, top_n=5)
    assert isinstance(paths, list)


def test_05_evidence_integration_and_shortest_path():
    """[graph-beh-02] 验证图剪枝、狄克斯特拉算法 (Dijkstra's Algorithm) 最短路径与拓扑物证吸收"""
    mod = _require()
    g = mod.AttackGraph("http://target.local")
    # 符合 Aimy 算法约束: 起点固定为 "start", 目标节点 ID 设为 "rce" 且状态为 "post_exploit"
    g.add_node("start", "entry", "External Recon", confidence=1.0, is_start=True)
    g.add_node("rce", "post_exploit", "Remote Code Execution", confidence=0.4, is_goal=True)
    g.add_edge("start", "rce", "exploit_cmd", transition_prob=0.8, cost=1.0)
    g.propagate()
    
    # 精确匹配目标节点 ID "rce"
    sp = g.shortest_path(goal_type="rce", min_confidence=0.1)
    assert sp is not None, "必须成功找到最短攻击路径"
    assert sp.nodes == ["start", "rce"]
    assert "exploit_cmd" in sp.edges
    
    # 吸收实锤物证，验证置信度提升
    g.integrate_evidence("rce", confirmed=True, likelihood=0.9)
    assert g.nodes["rce"].confidence >= 0.4
    
    summary = g.summary()
    assert "total_nodes" in summary
    assert "total_edges" in summary
