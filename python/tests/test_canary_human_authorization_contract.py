# -*- coding: utf-8 -*-
"""
Human Authorization Boundary 契约（Phase 8-D）。

在 PromotionExecutionReceipt 后建立人工授权边界：
PromotionExecutionReceipt → HumanAuthorizationBoundary → HumanAuthorizationDecision。

本阶段只建立授权合同，不执行真实 Promotion。

严格限制：
  - 允许：新增 canary_human_authorization.py；新增 frozen request/decision dataclass；
    RuntimeBoundary 增加 forward 方法；Controller 保持纯委托。
  - 禁止：自动授权；默认 allow；绕过人工确认；修改 gates/*；修改 verifier/*；修改 findings/models.py。

依赖方向（单向，禁止 Controller 直接 import authorization module）：
    Controller -> RuntimeBoundary -> HumanAuthorizationBoundary

事实 1（valid receipt + authorized → AUTHORIZATION_GRANTED）：boundary.evaluate(valid receipt, authorized=True) → AUTHORIZATION_GRANTED。
事实 2（缺 receipt → BLOCK）：boundary.evaluate(None) → BLOCK。
事实 3（receipt 状态错误 → BLOCK）：boundary.evaluate(非 HANDOFF_READY receipt) → BLOCK。
事实 4（未授权 → AUTHORIZATION_BLOCKED）：boundary.evaluate(valid receipt, authorized=False) → AUTHORIZATION_BLOCKED。
事实 5（frozen immutable）：HumanAuthorizationDecision 为 frozen dataclass，赋值抛 AttributeError。
事实 6（Controller 不直接 import authorization module）：Controller 不 import canary_human_authorization。
事实 7（RuntimeBoundary 单向依赖）：RuntimeBoundary import authorization；Controller 不 import。
事实 8（无 PromotionGate 调用）：authorization 模块不 import PromotionGate；源码无 .promote(/.check_promotable(。
事实 9（无 IndependentVerifier 调用）：authorization 模块不 import IndependentVerifier；源码无 .verify(。
事实 10（无 Finding 创建）：authorization 模块不 create Finding()；源码无 Finding(/persist(/FindingStore。
事实 11（无 bounty）：authorization 模块不引用外部 bounty 平台。

禁止：调用 PromotionGate.promote() / check_promotable()；调用 IndependentVerifier.verify()；
创建真实 Finding；访问 FindingStore；访问真实目标；触碰 gates/* / verifier/*；修改
findings/models.py；自动授权；默认 allow；绕过人工确认；触网；读 filesystem。

RED 证明（实现前运行）：
    ModuleNotFoundError: No module named 'axiom.brain.canary_human_authorization'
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


from axiom.brain.canary_human_authorization import (  # noqa: E402
    AUTHORIZATION_GRANTED,
    AUTHORIZATION_BLOCKED,
    HumanAuthorizationBoundary,
    HumanAuthorizationDecision,
)
from axiom.brain.canary_promotion_execution_handoff import (  # noqa: E402
    HANDOFF_READY,
    PromotionExecutionReceipt,
)
from axiom.brain.canary_runtime_boundary import CanaryRuntimeBoundary  # noqa: E402
from axiom.brain.canary_controller import CanaryController  # noqa: E402


# ---------------------------------------------------------------------------
# Fixtures（占位引用，非真实对象）
# ---------------------------------------------------------------------------
def _receipt(**kw) -> PromotionExecutionReceipt:
    base = dict(
        candidate_id="candidate-123",
        handoff_status=HANDOFF_READY,
        reason="",
    )
    base.update(kw)
    return PromotionExecutionReceipt(**base)


class HumanAuthorizationContractTests(unittest.TestCase):
    """Human Authorization Boundary 契约。"""

    def setUp(self) -> None:
        self.boundary = HumanAuthorizationBoundary()

    # ---- 事实 1：valid receipt + authorized → AUTHORIZATION_GRANTED ----
    def test_01_valid_grants(self) -> None:
        decision = self.boundary.evaluate(_receipt(), authorized=True)
        self.assertEqual(decision.status, AUTHORIZATION_GRANTED)
        self.assertEqual(decision.candidate_id, "candidate-123")

    # ---- 事实 2：缺 receipt → BLOCK ----
    def test_02_missing_receipt_blocks(self) -> None:
        decision = self.boundary.evaluate(None)
        self.assertEqual(decision.status, "BLOCK")

    # ---- 事实 3：receipt 状态错误 → BLOCK ----
    def test_03_wrong_status_blocks(self) -> None:
        decision = self.boundary.evaluate(_receipt(handoff_status="BLOCK"))
        self.assertEqual(decision.status, "BLOCK")

    # ---- 事实 4：未授权 → AUTHORIZATION_BLOCKED ----
    def test_04_not_authorized_blocked(self) -> None:
        decision = self.boundary.evaluate(_receipt(), authorized=False)
        self.assertEqual(decision.status, AUTHORIZATION_BLOCKED)

    # ---- 事实 5：frozen immutable ----
    def test_05_decision_immutable(self) -> None:
        decision = self.boundary.evaluate(_receipt(), authorized=True)
        with self.assertRaises(AttributeError):
            decision.status = "BLOCK"  # type: ignore[misc]

    # ---- 事实 6：Controller 不直接 import authorization module ----
    def test_06_controller_no_direct_import(self) -> None:
        import axiom.brain.canary_controller as c
        leaked = {"canary_human_authorization", "HumanAuthorizationBoundary",
                  "HumanAuthorizationDecision", "HumanAuthorizationRequest"}
        self.assertTrue(leaked.isdisjoint(set(vars(c).keys())),
                        f"controller has authorization import: {leaked & set(vars(c).keys())}")

    def test_07_controller_delegates(self) -> None:
        controller = CanaryController()
        controller._runtime_boundary = CanaryRuntimeBoundary(
            human_authorization_boundary=HumanAuthorizationBoundary(),
        )
        decision = controller.prepare_human_authorization(_receipt(), authorized=True)
        self.assertEqual(decision.status, AUTHORIZATION_GRANTED)

    # ---- 事实 7：RuntimeBoundary 单向依赖 ----
    def test_08_runtime_boundary_one_way_dependency(self) -> None:
        import axiom.brain.canary_runtime_boundary as rb
        import axiom.brain.canary_controller as c
        self.assertIn("HumanAuthorizationBoundary", set(vars(rb).keys()),
                      "runtime boundary must import the authorization boundary (one-way)")
        self.assertNotIn("canary_human_authorization", set(vars(c).keys()),
                      "controller must NOT import the authorization module")

    def test_09_runtime_boundary_delegates(self) -> None:
        boundary = CanaryRuntimeBoundary(human_authorization_boundary=HumanAuthorizationBoundary())
        decision = boundary.prepare_human_authorization(_receipt(), authorized=True)
        self.assertEqual(decision.status, AUTHORIZATION_GRANTED)

    def test_10_runtime_boundary_no_boundary_blocks(self) -> None:
        boundary = CanaryRuntimeBoundary()
        decision = boundary.prepare_human_authorization(_receipt(), authorized=True)
        self.assertEqual(decision.status, "BLOCK")

    # ---- 事实 8：无 PromotionGate 调用 ----
    def test_11_no_promotion_gate_call(self) -> None:
        import axiom.brain.canary_human_authorization as m
        self.assertNotIn("PromotionGate", set(vars(m).keys()), "authorization imports PromotionGate")
        code_only = _strip_docstrings(inspect.getsource(m))
        self.assertNotIn(".promote(", code_only, "authorization calls PromotionGate.promote()")
        self.assertNotIn(".check_promotable(", code_only, "authorization calls check_promotable()")

    # ---- 事实 9：无 IndependentVerifier 调用 ----
    def test_12_no_independent_verifier_call(self) -> None:
        import axiom.brain.canary_human_authorization as m
        self.assertNotIn("IndependentVerifier", set(vars(m).keys()), "authorization imports IndependentVerifier")
        code_only = _strip_docstrings(inspect.getsource(m))
        self.assertNotIn(".verify(", code_only, "authorization calls IndependentVerifier.verify()")

    # ---- 事实 10：无 Finding 创建 ----
    def test_13_no_finding_creation(self) -> None:
        import axiom.brain.canary_human_authorization as m
        code_only = _strip_docstrings(inspect.getsource(m))
        self.assertNotIn("Finding(", code_only, "authorization creates Finding()")
        self.assertNotIn("persist(", code_only, "authorization calls persist()")
        self.assertNotIn("FindingStore", code_only, "authorization accesses FindingStore")

    # ---- 事实 11：无 bounty ----
    def test_14_no_bounty_submission(self) -> None:
        import axiom.brain.canary_human_authorization as m
        forbidden = {"requests", "httpx", "socket", "urllib", "submit_bounty"}
        leaked = forbidden & set(vars(m).keys())
        self.assertTrue(not leaked, f"authorization has bounty submission: {leaked}")
        code_only = _strip_docstrings(inspect.getsource(m))
        self.assertNotIn("submit_bounty(", code_only, "authorization calls external bounty submission")

    # ---- 附加：不既接 findings.models / EvidenceBinding / real canary ----
    def test_15_no_forbidden_originals_import(self) -> None:
        import axiom.brain.canary_human_authorization as m
        leaked = {"findings", "canary_finding", "FindingStore", "findings.models",
                  "EvidenceBinding", "canary_evidence_binding",
                  "canary_activation_gate", "canary_runtime_executor",
                  "PromotionGate", "IndependentVerifier"}
        self.assertTrue(leaked.isdisjoint(set(vars(m).keys())),
                        f"authorization imports forbidden originals: {leaked & set(vars(m).keys())}")

    # ---- 附加：no network ----
    def test_16_no_network_imports(self) -> None:
        import axiom.brain.canary_human_authorization as m
        forbidden = {"requests", "httpx", "socket", "urllib"}
        self.assertTrue(forbidden.isdisjoint(set(vars(m).keys())),
                        f"authorization network leaked: {forbidden & set(vars(m).keys())}")

    # ---- 附加：no filesystem ----
    def test_17_no_filesystem_access(self) -> None:
        import axiom.brain.canary_human_authorization as m
        for mod in ("os", "json", "Path"):
            self.assertNotIn(mod, set(vars(m).keys()),
                             f"authorization imports {mod} (filesystem access)")
        code_only = _strip_docstrings(inspect.getsource(m))
        self.assertNotIn("open(", code_only, "authorization reads a file")
        self.assertNotIn("authorized_canary.json", code_only,
                         "authorization references configs/local/authorized_canary.json in code")

    # ---- 关键：fail-closed，默认未授权（禁止自动授权 / 默认 allow）----
    def test_18_default_not_authorized_blocks(self) -> None:
        decision = self.boundary.evaluate(_receipt())
        self.assertEqual(decision.status, AUTHORIZATION_BLOCKED)


if __name__ == "__main__":
    unittest.main()
