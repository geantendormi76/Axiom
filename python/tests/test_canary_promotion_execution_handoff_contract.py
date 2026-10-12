# -*- coding: utf-8 -*-
"""
Promotion Execution Handoff 凭证契约（Phase 8-C）。

在 PromotionPipelineExecutionResult 后建立 Promotion 执行交接凭证边界：
PromotionPipelineExecutionResult → PromotionExecutionHandoffBoundary → PromotionExecutionReceipt。

本阶段不是执行真实 Promotion，只建立进入 Promotion 执行阶段前的 receipt contract。

严格限制：
  - 允许：新增 canary_promotion_execution_handoff.py；新增 frozen request/result dataclass；
    RuntimeBoundary 增加 forward 方法；Controller 继续只委托。
  - 禁止：调用 PromotionGate.promote() / check_promotable()；调用 IndependentVerifier.verify()；
    创建 Finding；访问 FindingStore；提交 bounty；访问真实目标；触碰 gates/*；修改 verifier/*；
    修改 findings/models.py。

依赖方向（单向，禁止 Controller 直接 import handoff 模块）：
    Controller -> RuntimeBoundary -> PromotionExecutionHandoffBoundary

事实 1（valid result → HANDOFF_READY）：boundary.evaluate(valid execution result) → HANDOFF_READY。
事实 2（缺 execution result → BLOCK）：boundary.evaluate(None) → BLOCK。
事实 3（wrong status → BLOCK）：boundary.evaluate(非 EXECUTION_ALLOWED result) → BLOCK。
事实 4（frozen immutable）：PromotionExecutionReceipt 为 frozen dataclass，赋值抛 AttributeError。
事实 5（Controller 不 import handoff module）：Controller 不 import canary_promotion_execution_handoff。
事实 6（RuntimeBoundary 单向依赖）：RuntimeBoundary import handoff；Controller 不 import。
事实 7（无 PromotionGate 调用）：handoff 模块不 import PromotionGate；源码无 .promote(/.check_promotable(。
事实 8（无 IndependentVerifier 调用）：handoff 模块不 import IndependentVerifier；源码无 .verify(。
事实 9（无 Finding 创建）：handoff 模块不 create Finding()；源码无 Finding(/persist(/FindingStore。
事实 10（无 bounty）：handoff 模块不引用外部 bounty 平台。

禁止：调用 PromotionGate.promote() / check_promotable()；调用 IndependentVerifier.verify()；
创建真实 Finding；访问 FindingStore；访问真实目标；触碰 gates/* / verifier/*；修改
findings/models.py；触网；读 filesystem。

RED 证明（实现前运行）：
    ModuleNotFoundError: No module named 'axiom.brain.canary_promotion_execution_handoff'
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


from axiom.brain.canary_promotion_execution_handoff import (  # noqa: E402
    HANDOFF_READY,
    PromotionExecutionHandoffBoundary,
    PromotionExecutionReceipt,
)
from axiom.brain.canary_promotion_pipeline_execution import (  # noqa: E402
    EXECUTION_ALLOWED,
    PromotionPipelineExecutionResult,
)
from axiom.brain.canary_runtime_boundary import CanaryRuntimeBoundary  # noqa: E402
from axiom.brain.canary_controller import CanaryController  # noqa: E402


# ---------------------------------------------------------------------------
# Fixtures（占位引用，非真实对象）
# ---------------------------------------------------------------------------
def _execution_result(**kw) -> PromotionPipelineExecutionResult:
    base = dict(
        candidate_id="candidate-123",
        execution_status=EXECUTION_ALLOWED,
        reason="",
    )
    base.update(kw)
    return PromotionPipelineExecutionResult(**base)


class PromotionExecutionHandoffContractTests(unittest.TestCase):
    """Promotion Execution Handoff 凭证契约。"""

    def setUp(self) -> None:
        self.boundary = PromotionExecutionHandoffBoundary()

    # ---- 事实 1：valid result → HANDOFF_READY ----
    def test_01_valid_allows_handoff(self) -> None:
        receipt = self.boundary.evaluate(_execution_result())
        self.assertEqual(receipt.handoff_status, HANDOFF_READY)
        self.assertEqual(receipt.candidate_id, "candidate-123")

    # ---- 事实 2：缺 execution result → BLOCK ----
    def test_02_missing_result_blocks(self) -> None:
        receipt = self.boundary.evaluate(None)
        self.assertEqual(receipt.handoff_status, "BLOCK")

    # ---- 事实 3：wrong status → BLOCK ----
    def test_03_wrong_status_blocks(self) -> None:
        receipt = self.boundary.evaluate(_execution_result(execution_status="BLOCK"))
        self.assertEqual(receipt.handoff_status, "BLOCK")

    # ---- 事实 4：frozen immutable ----
    def test_04_receipt_immutable(self) -> None:
        receipt = self.boundary.evaluate(_execution_result())
        with self.assertRaises(AttributeError):
            receipt.handoff_status = "BLOCK"  # type: ignore[misc]

    # ---- 事实 5：Controller 不 import handoff module ----
    def test_05_controller_no_direct_import(self) -> None:
        import axiom.brain.canary_controller as c
        leaked = {"canary_promotion_execution_handoff", "PromotionExecutionHandoffBoundary",
                  "PromotionExecutionReceipt", "PromotionExecutionHandoffRequest"}
        self.assertTrue(leaked.isdisjoint(set(vars(c).keys())),
                        f"controller has handoff import: {leaked & set(vars(c).keys())}")

    def test_06_controller_delegates(self) -> None:
        controller = CanaryController()
        controller._runtime_boundary = CanaryRuntimeBoundary(
            promotion_execution_handoff_boundary=PromotionExecutionHandoffBoundary(),
        )
        receipt = controller.prepare_promotion_execution_handoff(_execution_result())
        self.assertEqual(receipt.handoff_status, HANDOFF_READY)

    # ---- 事实 6：RuntimeBoundary 单向依赖 ----
    def test_07_runtime_boundary_one_way_dependency(self) -> None:
        import axiom.brain.canary_runtime_boundary as rb
        import axiom.brain.canary_controller as c
        self.assertIn("PromotionExecutionHandoffBoundary", set(vars(rb).keys()),
                      "runtime boundary must import the handoff boundary (one-way)")
        self.assertNotIn("canary_promotion_execution_handoff", set(vars(c).keys()),
                      "controller must NOT import the handoff module")

    def test_08_runtime_boundary_delegates(self) -> None:
        boundary = CanaryRuntimeBoundary(promotion_execution_handoff_boundary=PromotionExecutionHandoffBoundary())
        receipt = boundary.prepare_promotion_execution_handoff(_execution_result())
        self.assertEqual(receipt.handoff_status, HANDOFF_READY)

    def test_09_runtime_boundary_no_boundary_blocks(self) -> None:
        boundary = CanaryRuntimeBoundary()
        receipt = boundary.prepare_promotion_execution_handoff(_execution_result())
        self.assertEqual(receipt.handoff_status, "BLOCK")

    # ---- 事实 7：无 PromotionGate 调用 ----
    def test_10_no_promotion_gate_call(self) -> None:
        import axiom.brain.canary_promotion_execution_handoff as m
        self.assertNotIn("PromotionGate", set(vars(m).keys()), "handoff imports PromotionGate")
        code_only = _strip_docstrings(inspect.getsource(m))
        self.assertNotIn(".promote(", code_only, "handoff calls PromotionGate.promote()")
        self.assertNotIn(".check_promotable(", code_only, "handoff calls check_promotable()")

    # ---- 事实 8：无 IndependentVerifier 调用 ----
    def test_11_no_independent_verifier_call(self) -> None:
        import axiom.brain.canary_promotion_execution_handoff as m
        self.assertNotIn("IndependentVerifier", set(vars(m).keys()), "handoff imports IndependentVerifier")
        code_only = _strip_docstrings(inspect.getsource(m))
        self.assertNotIn(".verify(", code_only, "handoff calls IndependentVerifier.verify()")

    # ---- 事实 9：无 Finding 创建 ----
    def test_12_no_finding_creation(self) -> None:
        import axiom.brain.canary_promotion_execution_handoff as m
        code_only = _strip_docstrings(inspect.getsource(m))
        self.assertNotIn("Finding(", code_only, "handoff creates Finding()")
        self.assertNotIn("persist(", code_only, "handoff calls persist()")
        self.assertNotIn("FindingStore", code_only, "handoff accesses FindingStore")

    # ---- 事实 10：无 bounty ----
    def test_13_no_bounty_submission(self) -> None:
        import axiom.brain.canary_promotion_execution_handoff as m
        forbidden = {"requests", "httpx", "socket", "urllib", "submit_bounty"}
        leaked = forbidden & set(vars(m).keys())
        self.assertTrue(not leaked, f"handoff has bounty submission: {leaked}")
        code_only = _strip_docstrings(inspect.getsource(m))
        self.assertNotIn("submit_bounty(", code_only, "handoff calls external bounty submission")

    # ---- 附加：不既接 findings.models / EvidenceBinding / real canary ----
    def test_14_no_forbidden_originals_import(self) -> None:
        import axiom.brain.canary_promotion_execution_handoff as m
        leaked = {"findings", "canary_finding", "FindingStore", "findings.models",
                  "EvidenceBinding", "canary_evidence_binding",
                  "canary_activation_gate", "canary_runtime_executor",
                  "PromotionGate", "IndependentVerifier"}
        self.assertTrue(leaked.isdisjoint(set(vars(m).keys())),
                        f"handoff imports forbidden originals: {leaked & set(vars(m).keys())}")

    # ---- 附加：no network ----
    def test_15_no_network_imports(self) -> None:
        import axiom.brain.canary_promotion_execution_handoff as m
        forbidden = {"requests", "httpx", "socket", "urllib"}
        self.assertTrue(forbidden.isdisjoint(set(vars(m).keys())),
                        f"handoff network leaked: {forbidden & set(vars(m).keys())}")

    # ---- 附加：no filesystem ----
    def test_16_no_filesystem_access(self) -> None:
        import axiom.brain.canary_promotion_execution_handoff as m
        for mod in ("os", "json", "Path"):
            self.assertNotIn(mod, set(vars(m).keys()),
                             f"handoff imports {mod} (filesystem access)")
        code_only = _strip_docstrings(inspect.getsource(m))
        self.assertNotIn("open(", code_only, "handoff reads a file")
        self.assertNotIn("authorized_canary.json", code_only,
                         "handoff references configs/local/authorized_canary.json in code")


if __name__ == "__main__":
    unittest.main()
