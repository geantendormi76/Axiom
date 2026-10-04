# -*- coding: utf-8 -*-
"""
Axiom 风险评估引擎与 AST Worker 契约测试
严格断言：
1. DELETE 破坏性动词与敏感路由打标及分值上限；
2. IDOR 参数提取导致 idor-suspect 打标与加权；
3. ResearchTask 序列化契约与 Rust Orchestrator 100% 对齐；
4. AST Worker Stdio 管道协议健全性与容错能力。
"""

import io
import json
import pytest
from axiom.ast.models import EndpointIR
from axiom.ast.task import ResearchTask
from axiom.recon.risk_engine import RiskEngine
from axiom.recon.ast_worker import run_ast_worker


def test_risk_engine_destructive_delete_scoring() -> None:
    """【契约 1】DELETE 破坏性动作风险量化断言"""
    ep = EndpointIR(method="DELETE", path="/api/v1/orders/purge")
    evaluated = RiskEngine.evaluate(ep)

    assert "destructive" in evaluated.tags
    assert evaluated.risk_score >= 5.0  # 4.0(DELETE) + 1.0(purge)


def test_risk_engine_idor_parameter_detection() -> None:
    """【契约 2】提取到用户与订单 ID 参数时自动标记 idor-suspect"""
    ep = EndpointIR(
        method="GET",
        path="/api/v1/users/profile",
        extracted_params=["user_id", "auth_token"]
    )
    evaluated = RiskEngine.evaluate(ep)

    assert "idor-suspect" in evaluated.tags
    assert "sensitive-route" in evaluated.tags
    assert evaluated.risk_score >= 3.0


def test_research_task_assembly_and_rust_contract() -> None:
    """【契约 3】ResearchTask 装配与 Rust orchestrator 字段对齐断言"""
    ep = EndpointIR(
        method="DELETE",
        path="/api/admin/clear_cache",
        extracted_params=["confirm"]
    )
    RiskEngine.evaluate(ep)
    task = ResearchTask.from_endpoint(ep)

    assert task.method == "DELETE"
    assert task.hypothesis_id == "H-DESTRUCT-1"
    assert task.profile == "destructive_confirmation"
    assert task.priority == "P0"

    rust_dict = task.to_rust_task_dict()
    # 严格检验 Rust ResearchTask 必须字段
    for required in ("task_id", "endpoint_id", "coverage_id", "hypothesis_id", "profile", "method", "path"):
        assert required in rust_dict


def test_ast_worker_pipeline_from_code() -> None:
    """【契约 4】AST Worker 进程 Stdio 管道集成测试"""
    input_payload = {
        "code": "axios.post('/api/orders/batch_delete', { order_id: 1001 });"
    }

    stdin_stream = io.StringIO(json.dumps(input_payload))
    stdout_stream = io.StringIO()

    exit_code = run_ast_worker(stdin=stdin_stream, stdout=stdout_stream)
    assert exit_code == 0

    output_tasks = json.loads(stdout_stream.getvalue().strip())
    assert len(output_tasks) == 1
    task = output_tasks[0]

    assert task["method"] == "POST"
    assert task["path"] == "/api/orders/batch_delete"
    assert task["endpoint_id"] == "POST:/api/orders/batch_delete"
    assert task["hypothesis_id"] == "H-DESTRUCT-1"


def test_ast_worker_handles_malformed_input() -> None:
    """【契约 5】AST Worker 异常输入容错"""
    stdin_stream = io.StringIO("INVALID_JSON")
    stdout_stream = io.StringIO()

    exit_code = run_ast_worker(stdin=stdin_stream, stdout=stdout_stream)
    assert exit_code == 1
    assert "error" in stdout_stream.getvalue().lower()
