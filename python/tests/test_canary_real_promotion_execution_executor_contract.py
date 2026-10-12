# -*- coding: utf-8 -*-
"""
Real Promotion Execution Activation 契约（Phase 9-A）。

在 Phase 8-E RealPromotionExecutionResult 与现有 PromotionGate.promote() 之间建立真实执行调用层：
HumanAuthorizationDecision → RealPromotionExecutionExecutor → PromotionGate.promote() → Finding。

本阶段是第一个真正调用 PromotionGate.promote() 并经由其创建 Finding 的边界。

严格限制：
  - 只能新增 execution adapter，不修改 PromotionGate 内部逻辑。
  - PromotionGate 作为唯一 Finding 晋级入口。
  - 禁止复制 PromotionGate/check_promotable 逻辑。
  - 禁止直接创建 Finding（Finding 由 PromotionGate.promote() 创建，executor 只透传引用）。
  - 禁止绕过 PromotionGate。
  - 禁止调用 IndependentVerifier。
  - 禁止访问 Bounty Submission。
  - 禁止 Live Canary。
  - 保持 RuntimeBoundary 单向入口。
  - Controller 不直接 import execution 模块。

依赖方向（单向，禁止 Controller 直接 import execution 模块）：
    Controller -> RuntimeBoundary -> RealPromotionExecutionExecutor

事实 1（AUTHORIZATION_GRANTED + gate 可用 + accept → EXECUTION_ACCEPTED）：executor.execute(valid auth, gate accept) → EXECUTION_ACCEPTED。
事实 2（未授权 → BLOCK）：executor.execute(非 AUTHORIZATION_GRANTED) → BLOCK。
事实 3（PromotionGate 缺失 → BLOCK）：executor.execute(valid auth, gate=None) → BLOCK。
事实 4（PromotionGate reject → BLOCK）：executor.execute(valid auth, gate reject) → BLOCK。
事实 5（frozen immutable）：RealPromotionExecutionReceipt 为 frozen dataclass，赋值抛 AttributeError。
事实 6（Controller 不直接 import execution 模块）：Controller 不 import canary_real_promotion_executor。
事实 7（RuntimeBoundary 单向依赖）：RuntimeBoundary import execution 模块；Controller 不 import。
事实 8（不绕过 PromotionGate）：executor 调用 .promote(；源码无 Finding( 直接创建。
事实 9（不调用 IndependentVerifier）：executor 不 import IndependentVerifier；源码无 .verify(。
事实 10（不进入 bounty）：executor 不引用外部 bounty 平台。

禁止：调用 PromotionGate.check_promotable()；调用 IndependentVerifier.verify()；
创建真实 Finding；import findings.models；write FindingStore；调用 bounty API；触网；读
filesystem；既接 EvidenceBinding；绕过 PromotionGate。

RED 证明（实现前运行）：
    ModuleNotFoundError: No module named 'axiom.brain.canary_real_promotion_executor'
"""

import os
import re
import sys
import unittest
import inspect
from typing import Any

_CORE_SRC = os.path.join(
    os.path.dirname(os.path.abspath(__file__)), "..", "..", "packages", "core", "src",
)
if _CORE_SRC not in sys.path:
    sys.path.insert(0, _CORE_SRC)


def _strip_docstrings(source: str) -> str:
    """移除所有 triple-quote 字符串（docstring），仅保留代码文本避免 docstring 假阳性。"""
    return re.sub(r'""".*?"""', '', source, flags=re.S)


from axiom.brain.canary_real_promotion_executor import (  # noqa: E402
    EXECUTION_ACCEPTED,
    RealPromotionExecutionExecutor,
    RealPromotionExecutionReceipt,
)
from axiom.brain.canary_human_authorization import (  # noqa: E402
    AUTHORIZATION_GRANTED,
    HumanAuthorizationDecision,
)
from axiom.brain.canary_runtime_boundary import CanaryRuntimeBoundary  # noqa: E402
from axiom.brain.canary_controller import CanaryController  # noqa: E402


# ---------------------------------------------------------------------------
# Fixtures（占位引用，非真实对象；duck typing gate）
# ---------------------------------------------------------------------------
class _FakeGate:
    """占位 PromotionGate 引用（duck typing，非真实 PromotionGate）。

    promote() 由 gate 内部创建 Finding-like 对象并返回（accept）；
    reject 模式下返回 None（模拟 PromotionGate 拒绝跃迁）。
    """

    def __init__(self, reject: bool = False) -> None:
        self._reject = reject

    def promote(self, authorization_decision: Any) -> Any:
        if self._reject:
            return None
        # 由 Gate 创建 Finding-like 对象（executor 不创建 Finding）。
        return type("Finding", (), {"id": "finding-123"})()


def _authorization(**kw) -> HumanAuthorizationDecision:
    base = dict(
        candidate_id="candidate-123",
        status=AUTHORIZATION_GRANTED,
        reason="",
    )
    base.update(kw)
    return HumanAuthorizationDecision(**base)


class RealPromotionExecutionExecutorContractTests(unittest.TestCase):
    """Real Promotion Execution Activation 契约。"""

    def setUp(self) -> None:
        self.accept_gate = _FakeGate(reject=False)
        self.reject_gate = _FakeGate(reject=True)

    # ---- 事实 1：AUTHORIZATION_GRANTED + gate accept → EXECUTION_ACCEPTED ----
    def test_01_accept_allows_execution(self) -> None:
        executor = RealPromotionExecutionExecutor(promotion_gate=self.accept_gate)
        result = executor.execute(_authorization())
        self.assertEqual(result.execution_status, EXECUTION_ACCEPTED)
        self.assertEqual(result.candidate_id, "candidate-123")
        self.assertIsNotNone(result.finding)

    # ---- 事实 2：未授权 → BLOCK ----
    def test_02_not_authorized_blocks(self) -> None:
        executor = RealPromotionExecutionExecutor(promotion_gate=self.accept_gate)
        result = executor.execute(_authorization(status="BLOCK"))
        self.assertEqual(result.execution_status, "BLOCK")

    # ---- 事实 3：PromotionGate 缺失 → BLOCK ----
    def test_03_gate_missing_blocks(self) -> None:
        executor = RealPromotionExecutionExecutor(promotion_gate=None)
        result = executor.execute(_authorization())
        self.assertEqual(result.execution_status, "BLOCK")

    # ---- 事实 4：PromotionGate reject → BLOCK ----
    def test_04_gate_reject_blocks(self) -> None:
        executor = RealPromotionExecutionExecutor(promotion_gate=self.reject_gate)
        result = executor.execute(_authorization())
        self.assertEqual(result.execution_status, "BLOCK")

    # ---- 事实 5：frozen immutable ----
    def test_05_receipt_immutable(self) -> None:
        executor = RealPromotionExecutionExecutor(promotion_gate=self.accept_gate)
        result = executor.execute(_authorization())
        with self.assertRaises(AttributeError):
            result.execution_status = "BLOCK"  # type: ignore[misc]

    # ---- 事实 6：Controller 不直接 import execution 模块 ----
    def test_06_controller_no_direct_import(self) -> None:
        import axiom.brain.canary_controller as c
        leaked = {"canary_real_promotion_executor", "RealPromotionExecutionExecutor",
                  "RealPromotionExecutionReceipt", "RealPromotionExecutionRequest"}
        self.assertTrue(leaked.isdisjoint(set(vars(c).keys())),
                        f"controller has execution import: {leaked & set(vars(c).keys())}")

    def test_07_controller_delegates(self) -> None:
        controller = CanaryController()
        controller._runtime_boundary = CanaryRuntimeBoundary(
            real_promotion_execution_executor=RealPromotionExecutionExecutor(promotion_gate=self.accept_gate),
        )
        result = controller.execute_real_promotion(_authorization())
        self.assertEqual(result.execution_status, EXECUTION_ACCEPTED)

    # ---- 事实 7：RuntimeBoundary 单向依赖 ----
    def test_08_runtime_boundary_one_way_dependency(self) -> None:
        import axiom.brain.canary_runtime_boundary as rb
        import axiom.brain.canary_controller as c
        self.assertIn("RealPromotionExecutionExecutor", set(vars(rb).keys()),
                      "runtime boundary must import the execution executor (one-way)")
        self.assertNotIn("canary_real_promotion_executor", set(vars(c).keys()),
                      "controller must NOT import the execution module")

    def test_09_runtime_boundary_delegates(self) -> None:
        boundary = CanaryRuntimeBoundary(real_promotion_execution_executor=RealPromotionExecutionExecutor(promotion_gate=self.accept_gate))
        result = boundary.execute_real_promotion(_authorization())
        self.assertEqual(result.execution_status, EXECUTION_ACCEPTED)

    def test_10_runtime_boundary_no_executor_blocks(self) -> None:
        boundary = CanaryRuntimeBoundary()
        result = boundary.execute_real_promotion(_authorization())
        self.assertEqual(result.execution_status, "BLOCK")

    # ---- 事实 8：不绕过 PromotionGate（调用 .promote(；源码无 Finding( 直接创建）----
    def test_11_no_bypass_and_no_finding_creation(self) -> None:
        import axiom.brain.canary_real_promotion_executor as m
        code_only = _strip_docstrings(inspect.getsource(m))
        self.assertIn(".promote(", code_only, "executor must call PromotionGate.promote()")
        self.assertNotIn(".check_promotable(", code_only, "executor duplicates check_promotable()")
        self.assertNotIn("Finding(", code_only, "executor creates Finding() directly (bypass)")
        self.assertNotIn("persist(", code_only, "executor calls persist()")
        self.assertNotIn("FindingStore", code_only, "executor accesses FindingStore")

    # ---- 事实 9：不调用 IndependentVerifier ----
    def test_12_no_independent_verifier(self) -> None:
        import axiom.brain.canary_real_promotion_executor as m
        self.assertNotIn("IndependentVerifier", set(vars(m).keys()), "executor imports IndependentVerifier")
        code_only = _strip_docstrings(inspect.getsource(m))
        self.assertNotIn(".verify(", code_only, "executor calls IndependentVerifier.verify()")

    # ---- 事实 10：不进入 bounty ----
    def test_13_no_bounty(self) -> None:
        import axiom.brain.canary_real_promotion_executor as m
        forbidden = {"requests", "httpx", "socket", "urllib", "submit_bounty"}
        leaked = forbidden & set(vars(m).keys())
        self.assertTrue(not leaked, f"executor has bounty submission: {leaked}")
        code_only = _strip_docstrings(inspect.getsource(m))
        self.assertNotIn("submit_bounty(", code_only, "executor calls external bounty submission")

    # ---- 附加：无 filesystem ----
    def test_14_no_filesystem(self) -> None:
        import axiom.brain.canary_real_promotion_executor as m
        for mod in ("os", "json", "Path"):
            self.assertNotIn(mod, set(vars(m).keys()),
                             f"executor imports {mod} (filesystem access)")
        code_only = _strip_docstrings(inspect.getsource(m))
        self.assertNotIn("open(", code_only, "executor reads a file")
        self.assertNotIn("authorized_canary.json", code_only,
                         "executor references configs/local/authorized_canary.json in code")

    # ---- 附加：无 network ----
    def test_15_no_network(self) -> None:
        import axiom.brain.canary_real_promotion_executor as m
        forbidden = {"requests", "httpx", "socket", "urllib"}
        self.assertTrue(forbidden.isdisjoint(set(vars(m).keys())),
                        f"executor network leaked: {forbidden & set(vars(m).keys())}")

    # ---- 附加：不既接 findings / EvidenceBinding / Canary 原语 ----
    def test_16_no_forbidden_originals(self) -> None:
        import axiom.brain.canary_real_promotion_executor as m
        leaked = {"findings", "canary_finding", "FindingStore", "findings.models",
                  "EvidenceBinding", "canary_evidence_binding",
                  "canary_activation_gate", "canary_runtime_executor", "IndependentVerifier"}
        self.assertTrue(leaked.isdisjoint(set(vars(m).keys())),
                        f"executor imports forbidden originals: {leaked & set(vars(m).keys())}")


if __name__ == "__main__":
    unittest.main()
