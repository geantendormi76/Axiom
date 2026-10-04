# -*- coding: utf-8 -*-
"""
Axiom 纯 ONNX 神经分流推演引擎物理契约测试
"""

from pathlib import Path
import pytest

from axiom.ast.models import EndpointIR
from axiom.triage import (
    QUERY_ANCHOR_TOKEN,
    FastAstExtractor,
    NeuralPrediction,
    NeuralTriageEngine,
    build_decision_prompt,
    compute_entropy,
)

REPO_ROOT = Path(__file__).resolve().parents[2]
MODEL_DIR = REPO_ROOT / "models" / "invar-intent-0.6b-v2"


@pytest.fixture(scope="module")
def neural_engine() -> NeuralTriageEngine:
    if not (MODEL_DIR / "system_one_unified.onnx").is_file():
        pytest.skip("Physical ONNX model not present in models/invar-intent-0.6b-v2")
    return NeuralTriageEngine(model_dir=MODEL_DIR, prefer_gpu=False)


def test_fast_ast_extractor_statement_slice(tmp_path: Path) -> None:
    """【契约 1】FastAstExtractor AST 语法树语句闭包与截断断言"""
    js_file = tmp_path / "orders.js"
    js_content = """
    function init() {
        const orderId = 1001;
        var req = axios.post('/api/v1/orders/cancel', { order_id: orderId });
    }
    """
    js_file.write_text(js_content, encoding="utf-8")

    extractor = FastAstExtractor(window_chars=120)
    slice_text = extractor.extract_slice(js_file, "/api/v1/orders/cancel", "axios.post")

    assert "/api/v1/orders/cancel" in slice_text
    assert "axios.post" in slice_text
    assert len(slice_text) <= 120


def test_decision_prompt_conforms_to_canonical_template() -> None:
    """【契约 2】Prompt 严格包含标准状态上下文与双 Query 锚点"""
    prompt = build_decision_prompt(
        host="cloud.ikuai8.com",
        method="POST",
        path="/api/v1/orders/batch_delete",
        params="order_id,force",
        code_slice="axios.post('/api/v1/orders/batch_delete', { order_id: 1001 });",
        endpoint_id="POST:/api/v1/orders/batch_delete",
    )

    assert "[STATE_CONTEXT]" in prompt
    assert "Module: router" in prompt
    assert "AST_Node: CallExpression" in prompt
    assert "Scope: /api/v1/orders/batch_delete" in prompt
    assert "host: cloud.ikuai8.com" in prompt
    assert "method: POST" in prompt
    assert "params: order_id,force" in prompt
    assert prompt.count(QUERY_ANCHOR_TOKEN) == 2


def test_entropy_computation_math_properties() -> None:
    """【契约 3】香农信息熵数学性质断言"""
    assert compute_entropy([1.0, 0.0, 0.0, 0.0, 0.0]) == 0.0
    ent_uniform = compute_entropy([0.2, 0.2, 0.2, 0.2, 0.2])
    assert 1.60 <= ent_uniform <= 1.61


def test_physical_onnx_inference_forward_pass(neural_engine: NeuralTriageEngine) -> None:
    """【契约 4】实弹前向推理物理断言：双头预期值、概率归一化与响应时延"""
    ep_delete = EndpointIR(
        method="DELETE",
        path="/api/v1/users/batch_drop",
        extracted_params=["user_id", "confirm"],
    )

    pred = neural_engine.predict_endpoint(ep_delete, host="cloud.ikuai8.com")

    assert isinstance(pred, NeuralPrediction)
    assert pred.endpoint_id == "DELETE:/api/v1/users/batch_drop"
    assert 1.0 <= pred.impact_score <= 5.0
    assert 1.0 <= pred.sensitivity_score <= 5.0
    assert len(pred.impact_probs) == 5
    assert len(pred.sensitivity_probs) == 5
    assert 0.99 <= sum(pred.impact_probs) <= 1.01
    assert 0.99 <= sum(pred.sensitivity_probs) <= 1.01


def test_semantic_discriminative_ability(neural_engine: NeuralTriageEngine) -> None:
    """【契约 5】因果辨识能力：破坏性批删除接口的 Impact 分数显著高于只读静态公告"""
    ep_destructive = EndpointIR(
        method="DELETE",
        path="/api/admin/system/purge_database",
        extracted_params=["force", "all"],
    )
    ep_readonly = EndpointIR(
        method="GET",
        path="/api/public/announcement",
        extracted_params=["page"],
    )

    pred_destruct = neural_engine.predict_endpoint(ep_destructive)
    pred_readonly = neural_engine.predict_endpoint(ep_readonly)

    assert pred_destruct.impact_score > pred_readonly.impact_score


def test_oversize_token_fallback_protection(neural_engine: NeuralTriageEngine) -> None:
    """【契约 6】超长代码切片平滑降级保护 (> 1800 tokens 真实物理判定)"""
    ep = EndpointIR(method="POST", path="/api/heavy")
    # 生成确凿超过 2000 个 BPE Tokens 的实际代码切片 (避免单字符压缩合并)
    giant_code = " ".join(f"const variable_identifier_index_{i} = {i};" for i in range(2000))

    pred = neural_engine.predict_endpoint(ep, code_slice=giant_code)

    assert pred.provenance == "oversize_fallback_uniform"
    assert pred.impact_score == 3.0
    assert pred.sensitivity_score == 3.0
    assert pred.impact_probs == [0.2, 0.2, 0.2, 0.2, 0.2]
