# -*- coding: utf-8 -*-
"""
Canary Promotion Execution Receipt Integration 契约（Phase 11-A = Canary Promotion Execution Receipt Integration Contract）。

复用已有 PromotionExecutionHandoffBoundary：
PromotionPipelineExecutionResult → PromotionExecutionRequest → PromotionExecutionReceipt。

原则：
  - 复用已有 PromotionExecutionHandoffBoundary（不新建 receipt 引擎 / 不新建 receipt 生成器 / 不新建 approval 机制）。
  - receipt 只是进入执行阶段前的凭证契约（PromotionExecutionReceipt），不执行真实晋级。

目标链：
  PromotionPipelineExecutionResult → PromotionExecutionRequest → PromotionExecutionReceipt。

禁止：新建 receipt 引擎 / 新建 receipt 生成器 / 新建 approval 机制 / 绕过 PromotionExecutionHandoffBoundary /
进入 Bounty Submission / PromotionGate.promote() / IndependentVerifier.verify() / BountySubmissionPackage / live target。

禁止：requests/httpx/socket/urllib / filesystem / Finding() / FindingStore / submit_bounty /
PromotionGate / IndependentVerifier。

依赖方向（单向，禁止 Controller 直接 import canary_promotion_execution_receipt_integration）：
    Controller → RuntimeBoundary → CanaryPromotionExecutionReceiptAdapter → PromotionExecutionHandoffBoundary

事实 1（valid execution result → RECEIPT_READY）：adapter.create_receipt(valid request) → RECEIPT_READY。
事实 2（request missing → BLOCK）：adapter.create_receipt(None) → BLOCK。
事实 3（execution result missing → BLOCK）：adapter.create_receipt(result=None request) → BLOCK。
事实 4（execution status invalid → BLOCK）：adapter.create_receipt(invalid execution_status) → BLOCK。
事实 5（missing receipt boundary → BLOCK）：adapter 未配 PromotionExecutionHandoffBoundary → BLOCK。
事实 6（frozen immutable）：CanaryPromotionExecutionReceiptResult 为 frozen dataclass，赋值抛 AttributeError。
事实 7（Controller 不直接 import canary_promotion_execution_receipt_integration）：Controller 不 import 本模块。
事实 8（RuntimeBoundary 单向依赖）：RuntimeBoundary import 本模块；Controller 不 import。
事实 9（RuntimeBoundary 委托）：RuntimeBoundary.prepare_canary_promotion_execution_receipt 委托 create_receipt。
事实 10（adapter 未接线 → BLOCK）：RuntimeBoundary 未配 adapter → BLOCK。
事实 11（无 network）：本模块不 import requests/httpx/socket/urllib。
事实 12（无 filesystem）：本模块不 import os/json/Path；源码无 open(。
事实 13（不创建 Finding）：本模块不 import findings；源码无 Finding(。
事实 14（不访问 FindingStore）：本模块不引用 FindingStore。
事实 15（不调用 PromotionGate.promote()）：本模块不 import PromotionGate；源码无 .promote(。
事实 16（不调用 IndependentVerifier.verify()）：本模块不 import IndependentVerifier；源码无 .verify(。

RED 证明（实现前运行）：
    ModuleNotFoundError: No module named 'axiom.brain.canary_promotion_execution_receipt_integration'
"""

import os
import re
import sys
import inspect
import unittest
from typing import Any

_CORE_SRC = os.path.join(
    os.path.dirname(os.path.abspath(__file__)), "..", "..", "packages", "core", "src",
)
if _CORE_SRC not in sys.path:
    sys.path.insert(0, _CORE_SRC)


def _strip_docstrings(source: str) -> str:
    """移除所有 triple-quote 字符串（docstring），仅保留代码文本避免 docstring 假阳性。"""
    return re.sub(r'""".*?"""', '', source, flags=re.S)


from axiom.brain.canary_promotion_execution_receipt_integration import (  # noqa: E402
    RECEIPT_READY,
    RECEIPT_BLOCKED,
    CanaryPromotionExecutionReceiptAdapter,
    CanaryPromotionExecutionReceiptResult,
)
from axiom.brain.canary_promotion_pipeline_execution import PromotionPipelineExecutionResult  # noqa: E402
from axiom.brain.canary_promotion_execution_handoff import PromotionExecutionHandoffBoundary  # noqa: E402
from axiom.brain.canary_runtime_boundary import CanaryRuntimeBoundary  # noqa: E402
from axiom.brain.canary_controller import CanaryController  # noqa: E402


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------
def _execution_result(execution_status: str = "EXECUTION_ALLOWED") -> Any:
    return PromotionPipelineExecutionResult(
        candidate_id="cand-123",
        execution_status=execution_status,
        reason="",
    )


def _request(promotion_pipeline_execution_result: Any) -> Any:
    from axiom.brain.canary_promotion_execution_receipt_integration import CanaryPromotionExecutionReceiptRequest
    return CanaryPromotionExecutionReceiptRequest(promotion_pipeline_execution_result=promotion_pipeline_execution_result)


class CanaryPromotionExecutionReceiptAdapterContractTests(unittest.TestCase):
    """Canary Promotion Execution Receipt Integration 契约。"""

    def setUp(self) -> None:
        # 复用已有 PromotionExecutionHandoffBoundary（只建进入执行阶段前的 receipt contract）。
        self.handoff_boundary = PromotionExecutionHandoffBoundary()

    # ---- 事实 1：valid execution result → RECEIPT_READY ----
    def test_01_valid_allows_ready(self) -> None:
        adapter = CanaryPromotionExecutionReceiptAdapter(promotion_execution_handoff_boundary=self.handoff_boundary)
        result = adapter.create_receipt(_request(_execution_result()))
        self.assertEqual(result.receipt_status, RECEIPT_READY)
        self.assertIsNotNone(result.promotion_execution_receipt)

    # ---- 事实 2：request missing → BLOCK ----
    def test_02_missing_request_blocks(self) -> None:
        adapter = CanaryPromotionExecutionReceiptAdapter(promotion_execution_handoff_boundary=self.handoff_boundary)
        result = adapter.create_receipt(None)
        self.assertEqual(result.receipt_status, RECEIPT_BLOCKED)

    # ---- 事实 3：execution result missing → BLOCK ----
    def test_03_missing_result_blocks(self) -> None:
        adapter = CanaryPromotionExecutionReceiptAdapter(promotion_execution_handoff_boundary=self.handoff_boundary)
        result = adapter.create_receipt(_request(promotion_pipeline_execution_result=None))
        self.assertEqual(result.receipt_status, RECEIPT_BLOCKED)

    # ---- 事实 4：execution status invalid → BLOCK ----
    def test_04_invalid_execution_status_blocks(self) -> None:
        adapter = CanaryPromotionExecutionReceiptAdapter(promotion_execution_handoff_boundary=self.handoff_boundary)
        result = adapter.create_receipt(_request(_execution_result(execution_status="EXECUTION_BLOCKED")))
        self.assertEqual(result.receipt_status, RECEIPT_BLOCKED)

    # ---- 事实 5：missing receipt boundary → BLOCK ----
    def test_05_missing_receipt_boundary_blocks(self) -> None:
        adapter = CanaryPromotionExecutionReceiptAdapter(promotion_execution_handoff_boundary=None)
        result = adapter.create_receipt(_request(_execution_result()))
        self.assertEqual(result.receipt_status, RECEIPT_BLOCKED)

    # ---- 事实 6：frozen immutable ----
    def test_06_frozen_immutable(self) -> None:
        adapter = CanaryPromotionExecutionReceiptAdapter(promotion_execution_handoff_boundary=self.handoff_boundary)
        result = adapter.create_receipt(_request(_execution_result()))
        with self.assertRaises(AttributeError):
            result.receipt_status = "BLOCK"  # type: ignore[misc]

    # ---- 事实 7：Controller 不直接 import canary_promotion_execution_receipt_integration ----
    def test_07_controller_no_direct_import(self) -> None:
        import axiom.brain.canary_controller as c
        leaked = {"canary_promotion_execution_receipt_integration", "CanaryPromotionExecutionReceiptAdapter",
                  "CanaryPromotionExecutionReceiptResult", "CanaryPromotionExecutionReceiptRequest"}
        self.assertTrue(leaked.isdisjoint(set(vars(c).keys())),
                        f"controller has canary_promotion_execution_receipt_integration import: {leaked & set(vars(c).keys())}")

    # ---- 事实 8：RuntimeBoundary 单向依赖 ----
    def test_08_runtime_boundary_one_way_dependency(self) -> None:
        import axiom.brain.canary_runtime_boundary as rb
        import axiom.brain.canary_controller as c
        self.assertIn("CanaryPromotionExecutionReceiptAdapter", set(vars(rb).keys()),
                      "runtime boundary must import canary_promotion_execution_receipt_integration (one-way)")
        self.assertNotIn("canary_promotion_execution_receipt_integration", set(vars(c).keys()),
                      "controller must NOT import canary_promotion_execution_receipt_integration")

    # ---- 事实 9：RuntimeBoundary 委托 ----
    def test_09_runtime_boundary_delegates(self) -> None:
        boundary = CanaryRuntimeBoundary(
            canary_promotion_execution_receipt_adapter=CanaryPromotionExecutionReceiptAdapter(promotion_execution_handoff_boundary=self.handoff_boundary))
        result = boundary.prepare_canary_promotion_execution_receipt(_request(_execution_result()))
        self.assertEqual(result.receipt_status, RECEIPT_READY)

    # ---- 事实 10：adapter 未接线 → BLOCK ----
    def test_10_runtime_boundary_unwired_blocks(self) -> None:
        boundary = CanaryRuntimeBoundary()
        result = boundary.prepare_canary_promotion_execution_receipt(_request(_execution_result()))
        self.assertEqual(result.receipt_status, RECEIPT_BLOCKED)

    # ---- 事实 11：无 network ----
    def test_11_no_network(self) -> None:
        import axiom.brain.canary_promotion_execution_receipt_integration as m
        forbidden = {"requests", "httpx", "socket", "urllib"}
        self.assertTrue(forbidden.isdisjoint(set(vars(m).keys())),
                        f"module network leaked: {forbidden & set(vars(m).keys())}")

    # ---- 事实 12：无 filesystem ----
    def test_12_no_filesystem(self) -> None:
        import axiom.brain.canary_promotion_execution_receipt_integration as m
        for mod in ("os", "json", "Path"):
            self.assertNotIn(mod, set(vars(m).keys()), f"module imports {mod} (filesystem)")
        code_only = _strip_docstrings(inspect.getsource(m))
        self.assertNotIn("open(", code_only, "module reads a file")
        self.assertNotIn("authorized_canary.json", code_only,
                         "module references configs/local/authorized_canary.json in code")

    # ---- 事实 13：不创建 Finding ----
    def test_13_no_finding(self) -> None:
        import axiom.brain.canary_promotion_execution_receipt_integration as m
        self.assertNotIn("findings", set(vars(m).keys()), "module imports findings")
        code_only = _strip_docstrings(inspect.getsource(m))
        self.assertNotIn("Finding(", code_only, "module creates Finding() directly")
        self.assertNotIn("FindingStore", code_only, "module references FindingStore")

    # ---- 事实 14：不访问 FindingStore ----
    def test_14_no_finding_store(self) -> None:
        import axiom.brain.canary_promotion_execution_receipt_integration as m
        code_only = _strip_docstrings(inspect.getsource(m))
        self.assertNotIn("FindingStore", code_only, "module accesses FindingStore")
        self.assertNotIn("Finding(", code_only, "module creates Finding() directly")

    # ---- 事实 15：不调用 PromotionGate.promote() ----
    def test_15_no_promotion_gate(self) -> None:
        import axiom.brain.canary_promotion_execution_receipt_integration as m
        self.assertNotIn("PromotionGate", set(vars(m).keys()), "module imports PromotionGate")
        code_only = _strip_docstrings(inspect.getsource(m))
        self.assertNotIn(".promote(", code_only, "module calls PromotionGate.promote()")

    # ---- 事实 16：不调用 IndependentVerifier.verify() ----
    def test_16_no_independent_verifier(self) -> None:
        import axiom.brain.canary_promotion_execution_receipt_integration as m
        self.assertNotIn("IndependentVerifier", set(vars(m).keys()), "module imports IndependentVerifier")
        code_only = _strip_docstrings(inspect.getsource(m))
        self.assertNotIn(".verify(", code_only, "module calls IndependentVerifier.verify()")


if __name__ == "__main__":
    unittest.main()
