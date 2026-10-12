# -*- coding: utf-8 -*-
"""
Promotion Pipeline Activation 契约（Phase 8-B）。

在 Existing Promotion Pipeline Adapter 之后建立受控执行调用边界：
PromotionPipelineResult → PromotionPipelineExecutionBoundary → PromotionPipelineExecutionResult。

本阶段是真实晋级前的最后一个受控边界：只判断「执行是否允许」，不执行真实晋级。

严格限制：
  - 允许：新增 canary_promotion_pipeline_execution.py；新增 request/result frozen contract；
    RuntimeBoundary 增加 forward 方法；Controller 继续只委托。
  - 禁止：调用 PromotionGate.promote()；调用 IndependentVerifier.verify()；
    创建真实 Finding；访问 FindingStore；提交 bounty；触碰 gates/*；修改 verifier/*；
    修改 findings/models.py；触碰真实 Canary。

依赖方向（单向，禁止 Controller 直接 import execution 模块）：
    Controller -> RuntimeBoundary -> PromotionPipelineExecutionBoundary

事实 1（missing pipeline result → BLOCK）：adapter.evaluate(None) → BLOCK。
事实 2（wrong status → BLOCK）：adapter.evaluate(非 PIPELINE_READY result) → BLOCK。
事实 3（valid ready → EXECUTION_ALLOWED）：adapter.evaluate(PIPELINE_READY result) → EXECUTION_ALLOWED。
事实 4（frozen immutable）：PromotionPipelineExecutionResult 为 frozen dataclass，赋值抛 AttributeError。
事实 5（Controller no direct import）：Controller 不 import canary_promotion_pipeline_execution 模块。
事实 6（RuntimeBoundary delegation）：Controller 委托 RuntimeBoundary；RuntimeBoundary import execution。
事实 7（no Finding creation）：execution 模块不 create Finding()。
事实 8（no bounty）：execution 模块不引用外部 bounty 平台。
事实 9（no PromotionGate.promote()）：execution 模块不 import PromotionGate；不调用 promote()。
事实 10（no IndependentVerifier.verify()）：execution 模块不 import IndependentVerifier；不调用 verify()。

禁止：调用 PromotionGate.promote() / check_promotable()；调用 IndependentVerifier.verify()；
创建真实 Finding；访问 FindingStore；提交 bounty；触碰 gates/* / verifier/*；修改
findings/models.py；触碰真实 Canary；触网；读 filesystem。

RED 证明（实现前运行）：
    ModuleNotFoundError: No module named 'axiom.brain.canary_promotion_pipeline_execution'
"""

import os
import re
import sys
import unittest
import inspect

_CORE_SRC = os.path.join(
    os.path.dirname(os.path.abspath(__file__)), "..", "..", "packages", "core", "src",
)
if _CORE_SRC not in sys.path:
    sys.path.insert(0, _CORE_SRC)


def _strip_docstrings(source: str) -> str:
    """移除所有 triple-quote 字符串（docstring），仅保留代码文本避免 docstring 假阳性。"""
    return re.sub(r'""".*?"""', '', source, flags=re.S)


from axiom.brain.canary_promotion_pipeline_execution import (  # noqa: E402
    EXECUTION_ALLOWED,
    PromotionPipelineExecutionAdapter,
    PromotionPipelineExecutionResult,
)
from axiom.brain.canary_promotion_pipeline_adapter import (  # noqa: E402
    PIPELINE_READY,
    PromotionPipelineResult,
)
from axiom.brain.canary_runtime_boundary import CanaryRuntimeBoundary  # noqa: E402
from axiom.brain.canary_controller import CanaryController  # noqa: E402


# ---------------------------------------------------------------------------
# Fixtures（占位引用，非真实对象）
# ---------------------------------------------------------------------------
def _result(**kw) -> PromotionPipelineResult:
    base = dict(
        candidate_id="candidate-123",
        pipeline_status=PIPELINE_READY,
        reason="",
    )
    base.update(kw)
    return PromotionPipelineResult(**base)


class PromotionPipelineExecutionContractTests(unittest.TestCase):
    """Promotion Pipeline Activation 契约。"""

    def setUp(self) -> None:
        self.adapter = PromotionPipelineExecutionAdapter()

    # ---- 事实 3：valid ready → EXECUTION_ALLOWED ----
    def test_01_valid_ready_allows(self) -> None:
        execution = self.adapter.evaluate(_result())
        self.assertEqual(execution.execution_status, EXECUTION_ALLOWED)
        self.assertEqual(execution.candidate_id, "candidate-123")

    # ---- 事实 1：missing pipeline result → BLOCK ----
    def test_02_missing_result_blocks(self) -> None:
        execution = self.adapter.evaluate(None)
        self.assertEqual(execution.execution_status, "BLOCK")

    # ---- 事实 2：wrong status → BLOCK ----
    def test_03_wrong_status_blocks(self) -> None:
        execution = self.adapter.evaluate(_result(pipeline_status="BLOCK"))
        self.assertEqual(execution.execution_status, "BLOCK")

    # ---- 事实 4：frozen immutable ----
    def test_04_result_immutable(self) -> None:
        execution = self.adapter.evaluate(_result())
        with self.assertRaises(AttributeError):
            execution.execution_status = "BLOCK"  # type: ignore[misc]

    # ---- 事实 5：Controller no direct import ----
    def test_05_controller_no_direct_import(self) -> None:
        import axiom.brain.canary_controller as c
        leaked = {"canary_promotion_pipeline_execution", "PromotionPipelineExecutionAdapter",
                  "PromotionPipelineExecutionResult", "PromotionPipelineExecutionRequest"}
        self.assertTrue(leaked.isdisjoint(set(vars(c).keys())),
                        f"controller has execution import: {leaked & set(vars(c).keys())}")

    def test_06_controller_delegates(self) -> None:
        controller = CanaryController()
        controller._runtime_boundary = CanaryRuntimeBoundary(
            promotion_pipeline_execution_adapter=PromotionPipelineExecutionAdapter(),
        )
        execution = controller.prepare_promotion_pipeline_execution(_result())
        self.assertEqual(execution.execution_status, EXECUTION_ALLOWED)

    # ---- 事实 6：RuntimeBoundary delegation ----
    def test_07_runtime_boundary_one_way_dependency(self) -> None:
        import axiom.brain.canary_runtime_boundary as rb
        import axiom.brain.canary_controller as c
        self.assertIn("PromotionPipelineExecutionAdapter", set(vars(rb).keys()),
                      "runtime boundary must import the execution adapter (one-way)")
        self.assertNotIn("canary_promotion_pipeline_execution", set(vars(c).keys()),
                      "controller must NOT import the execution module")

    def test_08_runtime_boundary_delegates(self) -> None:
        boundary = CanaryRuntimeBoundary(promotion_pipeline_execution_adapter=PromotionPipelineExecutionAdapter())
        execution = boundary.prepare_promotion_pipeline_execution(_result())
        self.assertEqual(execution.execution_status, EXECUTION_ALLOWED)

    def test_09_runtime_boundary_no_adapter_blocks(self) -> None:
        boundary = CanaryRuntimeBoundary()
        execution = boundary.prepare_promotion_pipeline_execution(_result())
        self.assertEqual(execution.execution_status, "BLOCK")

    # ---- 事实 7：no Finding creation ----
    def test_10_no_finding_creation(self) -> None:
        import axiom.brain.canary_promotion_pipeline_execution as m
        code_only = _strip_docstrings(inspect.getsource(m))
        self.assertNotIn("Finding(", code_only, "execution creates Finding()")
        self.assertNotIn("persist(", code_only, "execution calls persist()")
        self.assertNotIn("FindingStore", code_only, "execution accesses FindingStore")

    # ---- 事实 8：no bounty ----
    def test_11_no_bounty_submission(self) -> None:
        import axiom.brain.canary_promotion_pipeline_execution as m
        forbidden = {"requests", "httpx", "socket", "urllib", "submit_bounty"}
        leaked = forbidden & set(vars(m).keys())
        self.assertTrue(not leaked, f"execution has bounty submission: {leaked}")
        code_only = _strip_docstrings(inspect.getsource(m))
        self.assertNotIn("submit_bounty(", code_only, "execution calls external bounty submission")

    # ---- 事实 9：no PromotionGate.promote() ----
    def test_12_no_promotion_gate_promote(self) -> None:
        import axiom.brain.canary_promotion_pipeline_execution as m
        self.assertNotIn("PromotionGate", set(vars(m).keys()),
                         "execution imports PromotionGate")
        code_only = _strip_docstrings(inspect.getsource(m))
        self.assertNotIn(".promote(", code_only, "execution calls PromotionGate.promote()")
        self.assertNotIn(".check_promotable(", code_only, "execution calls check_promotable()")

    # ---- 事实 10：no IndependentVerifier.verify() ----
    def test_13_no_independent_verifier_verify(self) -> None:
        import axiom.brain.canary_promotion_pipeline_execution as m
        self.assertNotIn("IndependentVerifier", set(vars(m).keys()),
                         "execution imports IndependentVerifier")
        code_only = _strip_docstrings(inspect.getsource(m))
        self.assertNotIn(".verify(", code_only, "execution calls IndependentVerifier.verify()")

    # ---- 附加：不既接 findings.models / EvidenceBinding / real canary ----
    def test_14_no_forbidden_originals_import(self) -> None:
        import axiom.brain.canary_promotion_pipeline_execution as m
        leaked = {"findings", "canary_finding", "FindingStore", "findings.models",
                  "EvidenceBinding", "canary_evidence_binding",
                  "canary_activation_gate", "canary_runtime_executor",
                  "PromotionGate", "IndependentVerifier"}
        self.assertTrue(leaked.isdisjoint(set(vars(m).keys())),
                        f"execution imports forbidden originals: {leaked & set(vars(m).keys())}")

    # ---- 附加：no network ----
    def test_15_no_network_imports(self) -> None:
        import axiom.brain.canary_promotion_pipeline_execution as m
        forbidden = {"requests", "httpx", "socket", "urllib"}
        self.assertTrue(forbidden.isdisjoint(set(vars(m).keys())),
                        f"execution network leaked: {forbidden & set(vars(m).keys())}")

    # ---- 附加：no filesystem ----
    def test_16_no_filesystem_access(self) -> None:
        import axiom.brain.canary_promotion_pipeline_execution as m
        for mod in ("os", "json", "Path"):
            self.assertNotIn(mod, set(vars(m).keys()),
                             f"execution imports {mod} (filesystem access)")
        code_only = _strip_docstrings(inspect.getsource(m))
        self.assertNotIn("open(", code_only, "execution reads a file")
        self.assertNotIn("authorized_canary.json", code_only,
                         "execution references configs/local/authorized_canary.json in code")


if __name__ == "__main__":
    unittest.main()
