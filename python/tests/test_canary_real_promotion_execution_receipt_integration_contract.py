# -*- coding: utf-8 -*-
"""
Canary Real Promotion Execution Receipt Integration 契约（Phase 11-D = Canary Real Promotion Execution Receipt Integration Contract）。

复用已有 RealPromotionExecutionExecutor（仅作为 dependency availability gate，不调用 execute()）：
RealPromotionExecutionResult → RealPromotionExecutionReceiptRequest → RealPromotionExecutionReceipt。

原则：
  - 复用已有 RealPromotionExecutionExecutor（不新建 execution engine / 不新建 receipt generator / 不新建 PromotionGate /
    不新建 IndependentVerifier / 不新建 Finding / 不新建 EvidenceStore / 不新建 bounty submission）。
  - receipt 只是真实执行调用前的回执连接契约（RealPromotionExecutionReceipt），不触发真实执行。

目标链：
  RealPromotionExecutionResult → RealPromotionExecutionReceiptRequest → RealPromotionExecutionReceipt。

禁止：新建 execution engine / 新建 receipt generator / 新建 PromotionGate / 新建 IndependentVerifier / 新建 Finding /
新建 EvidenceStore / 新建 bounty submission / 绕过 RealPromotionExecutionExecutor.execute() 输入契约 /
进入 Bounty Submission / PromotionGate.promote() / IndependentVerifier.verify() / BountySubmissionPackage / live target。

禁止：requests/httpx/socket/urllib / filesystem / Finding() / FindingStore / submit_bounty /
PromotionGate / IndependentVerifier。

依赖方向（单向，禁止 Controller 直接 import canary_real_promotion_execution_receipt_integration）：
    Controller → RuntimeBoundary → CanaryRealPromotionExecutionReceiptAdapter → RealPromotionExecutionExecutor

事实 1（valid execution result → RECEIPT_READY）：adapter.create_receipt(valid request) → RECEIPT_READY。
事实 2（request missing → BLOCK）：adapter.create_receipt(None) → BLOCK。
事实 3（execution result missing → BLOCK）：adapter.create_receipt(result=None request) → BLOCK。
事实 4（execution_status invalid → BLOCK）：adapter.create_receipt(invalid execution_status) → BLOCK。
事实 5（executor unavailable → BLOCK）：adapter 未配 RealPromotionExecutionExecutor → BLOCK。
事实 6（frozen immutable）：CanaryRealPromotionExecutionReceiptResult 为 frozen dataclass，赋值抛 AttributeError。
事实 7（Controller 不直接 import canary_real_promotion_execution_receipt_integration）：Controller 不 import 本模块。
事实 8（RuntimeBoundary 单向依赖）：RuntimeBoundary import 本模块；Controller 不 import。
事实 9（RuntimeBoundary 委托）：RuntimeBoundary.prepare_canary_real_promotion_execution_receipt 委托 create_receipt。
事实 10（RuntimeBoundary 未接线 → BLOCK）：RuntimeBoundary 未配 adapter → BLOCK。
事实 11（无 network）：本模块不 import requests/httpx/socket/urllib。
事实 12（无 filesystem）：本模块不 import os/json/Path；源码无 open(。
事实 13（不创建 Finding）：本模块不 import findings；源码无 Finding(。
事实 14（不访问 FindingStore）：本模块不引用 FindingStore。
事实 15（不触发 PromotionGate.promote()）：本模块不 import PromotionGate；源码无 .promote(。
事实 16（不触发 IndependentVerifier.verify()）：本模块不 import IndependentVerifier；源码无 .verify(。

RED 证明（实现前运行）：
    ModuleNotFoundError: No module named 'axiom.brain.canary_real_promotion_execution_receipt_integration'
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


from axiom.brain.canary_real_promotion_execution_receipt_integration import (  # noqa: E402
    RECEIPT_READY,
    RECEIPT_BLOCKED,
    CanaryRealPromotionExecutionReceiptAdapter,
    CanaryRealPromotionExecutionReceiptResult,
)
from axiom.brain.canary_real_promotion_execution import RealPromotionExecutionResult  # noqa: E402
from axiom.brain.canary_real_promotion_executor import RealPromotionExecutionExecutor  # noqa: E402
from axiom.brain.canary_runtime_boundary import CanaryRuntimeBoundary  # noqa: E402
from axiom.brain.canary_controller import CanaryController  # noqa: E402


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------
def _execution_result(execution_status: str = "PROMOTION_EXECUTION_READY") -> Any:
    return RealPromotionExecutionResult(
        candidate_id="cand-123",
        execution_status=execution_status,
        reason="",
    )


def _request(real_promotion_execution_result: Any) -> Any:
    from axiom.brain.canary_real_promotion_execution_receipt_integration import CanaryRealPromotionExecutionReceiptRequest
    return CanaryRealPromotionExecutionReceiptRequest(real_promotion_execution_result=real_promotion_execution_result)


class CanaryRealPromotionExecutionReceiptAdapterContractTests(unittest.TestCase):
    """Canary Real Promotion Execution Receipt Integration 契约。"""

    def setUp(self) -> None:
        # 复用已有 RealPromotionExecutionExecutor（promotion_gate 注入；dependency availability gate）。
        self.executor = RealPromotionExecutionExecutor(promotion_gate=object())

    # ---- 事实 1：valid execution result → RECEIPT_READY ----
    def test_01_valid_allows_ready(self) -> None:
        adapter = CanaryRealPromotionExecutionReceiptAdapter(real_promotion_execution_executor=self.executor)
        result = adapter.create_receipt(_request(_execution_result()))
        self.assertEqual(result.receipt_status, RECEIPT_READY)
        self.assertIsNotNone(result.real_promotion_execution_receipt)

    # ---- 事实 2：request missing → BLOCK ----
    def test_02_missing_request_blocks(self) -> None:
        adapter = CanaryRealPromotionExecutionReceiptAdapter(real_promotion_execution_executor=self.executor)
        result = adapter.create_receipt(None)
        self.assertEqual(result.receipt_status, RECEIPT_BLOCKED)

    # ---- 事实 3：execution result missing → BLOCK ----
    def test_03_missing_execution_result_blocks(self) -> None:
        adapter = CanaryRealPromotionExecutionReceiptAdapter(real_promotion_execution_executor=self.executor)
        result = adapter.create_receipt(_request(real_promotion_execution_result=None))
        self.assertEqual(result.receipt_status, RECEIPT_BLOCKED)

    # ---- 事实 4：execution_status invalid → BLOCK ----
    def test_04_invalid_execution_status_blocks(self) -> None:
        adapter = CanaryRealPromotionExecutionReceiptAdapter(real_promotion_execution_executor=self.executor)
        result = adapter.create_receipt(_request(_execution_result(execution_status="PROMOTION_EXECUTION_BLOCKED")))
        self.assertEqual(result.receipt_status, RECEIPT_BLOCKED)

    # ---- 事实 5：executor unavailable → BLOCK ----
    def test_05_executor_unavailable_blocks(self) -> None:
        adapter = CanaryRealPromotionExecutionReceiptAdapter(real_promotion_execution_executor=None)
        result = adapter.create_receipt(_request(_execution_result()))
        self.assertEqual(result.receipt_status, RECEIPT_BLOCKED)

    # ---- 事实 6：frozen immutable ----
    def test_06_frozen_immutable(self) -> None:
        adapter = CanaryRealPromotionExecutionReceiptAdapter(real_promotion_execution_executor=self.executor)
        result = adapter.create_receipt(_request(_execution_result()))
        with self.assertRaises(AttributeError):
            result.receipt_status = "BLOCK"  # type: ignore[misc]

    # ---- 事实 7：Controller 不直接 import canary_real_promotion_execution_receipt_integration ----
    def test_07_controller_no_direct_import(self) -> None:
        import axiom.brain.canary_controller as c
        leaked = {"canary_real_promotion_execution_receipt_integration", "CanaryRealPromotionExecutionReceiptAdapter",
                  "CanaryRealPromotionExecutionReceiptResult", "CanaryRealPromotionExecutionReceiptRequest"}
        self.assertTrue(leaked.isdisjoint(set(vars(c).keys())),
                        f"controller has canary_real_promotion_execution_receipt_integration import: {leaked & set(vars(c).keys())}")

    # ---- 事实 8：RuntimeBoundary 单向依赖 ----
    def test_08_runtime_boundary_one_way_dependency(self) -> None:
        import axiom.brain.canary_runtime_boundary as rb
        import axiom.brain.canary_controller as c
        self.assertIn("CanaryRealPromotionExecutionReceiptAdapter", set(vars(rb).keys()),
                      "runtime boundary must import canary_real_promotion_execution_receipt_integration (one-way)")
        self.assertNotIn("canary_real_promotion_execution_receipt_integration", set(vars(c).keys()),
                      "controller must NOT import canary_real_promotion_execution_receipt_integration")

    # ---- 事实 9：RuntimeBoundary 委托 ----
    def test_09_runtime_boundary_delegates(self) -> None:
        boundary = CanaryRuntimeBoundary(
            canary_real_promotion_execution_receipt_adapter=CanaryRealPromotionExecutionReceiptAdapter(real_promotion_execution_executor=self.executor))
        result = boundary.prepare_canary_real_promotion_execution_receipt(_request(_execution_result()))
        self.assertEqual(result.receipt_status, RECEIPT_READY)

    # ---- 事实 10：RuntimeBoundary 未接线 → BLOCK ----
    def test_10_runtime_boundary_unwired_blocks(self) -> None:
        boundary = CanaryRuntimeBoundary()
        result = boundary.prepare_canary_real_promotion_execution_receipt(_request(_execution_result()))
        self.assertEqual(result.receipt_status, RECEIPT_BLOCKED)

    # ---- 事实 11：无 network ----
    def test_11_no_network(self) -> None:
        import axiom.brain.canary_real_promotion_execution_receipt_integration as m
        forbidden = {"requests", "httpx", "socket", "urllib"}
        self.assertTrue(forbidden.isdisjoint(set(vars(m).keys())),
                        f"module network leaked: {forbidden & set(vars(m).keys())}")

    # ---- 事实 12：无 filesystem ----
    def test_12_no_filesystem(self) -> None:
        import axiom.brain.canary_real_promotion_execution_receipt_integration as m
        for mod in ("os", "json", "Path"):
            self.assertNotIn(mod, set(vars(m).keys()), f"module imports {mod} (filesystem)")
        code_only = _strip_docstrings(inspect.getsource(m))
        self.assertNotIn("open(", code_only, "module reads a file")
        self.assertNotIn("authorized_canary.json", code_only,
                         "module references configs/local/authorized_canary.json in code")

    # ---- 事实 13：不创建 Finding ----
    def test_13_no_finding(self) -> None:
        import axiom.brain.canary_real_promotion_execution_receipt_integration as m
        self.assertNotIn("findings", set(vars(m).keys()), "module imports findings")
        code_only = _strip_docstrings(inspect.getsource(m))
        self.assertNotIn("Finding(", code_only, "module creates Finding() directly")
        self.assertNotIn("FindingStore", code_only, "module references FindingStore")

    # ---- 事实 14：不访问 FindingStore ----
    def test_14_no_finding_store(self) -> None:
        import axiom.brain.canary_real_promotion_execution_receipt_integration as m
        code_only = _strip_docstrings(inspect.getsource(m))
        self.assertNotIn("FindingStore", code_only, "module accesses FindingStore")
        self.assertNotIn("Finding(", code_only, "module creates Finding() directly")

    # ---- 事实 15：不触发 PromotionGate.promote() ----
    def test_15_no_promotion_gate(self) -> None:
        import axiom.brain.canary_real_promotion_execution_receipt_integration as m
        self.assertNotIn("PromotionGate", set(vars(m).keys()), "module imports PromotionGate")
        code_only = _strip_docstrings(inspect.getsource(m))
        self.assertNotIn(".promote(", code_only, "module calls PromotionGate.promote()")

    # ---- 事实 16：不触发 IndependentVerifier.verify() ----
    def test_16_no_independent_verifier(self) -> None:
        import axiom.brain.canary_real_promotion_execution_receipt_integration as m
        self.assertNotIn("IndependentVerifier", set(vars(m).keys()), "module imports IndependentVerifier")
        code_only = _strip_docstrings(inspect.getsource(m))
        self.assertNotIn(".verify(", code_only, "module calls IndependentVerifier.verify()")


if __name__ == "__main__":
    unittest.main()
