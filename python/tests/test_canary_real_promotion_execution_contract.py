# -*- coding: utf-8 -*-
"""
Real Promotion Execution Boundary 契约（Phase 8-E）。

建立 HumanAuthorizationDecision 与现有 PromotionGate.promote() 之间最小的连接层：
HumanAuthorizationDecision → RealPromotionExecutionAdapter → RealPromotionExecutionResult。

本阶段只建立真实晋级前的就绪连接契约，不执行真实晋级、不创建真实 Finding。

严格限制：
  - 允许：新增 canary_real_promotion_execution.py；新增 frozen request/result dataclass；
    RuntimeBoundary 增加 forward 方法；Controller 继续只委托。
  - 禁止：创建 Finding；import findings.models；write FindingStore；调用 bounty API；触网；读 filesystem。

依赖方向（单向，禁止 Controller 直接 import real promotion 模块）：
    Controller -> RuntimeBoundary -> RealPromotionExecutionAdapter

事实 1（valid authorization + gate available → PROMOTION_EXECUTION_READY）：adapter.evaluate(valid authorization, gate present) → PROMOTION_EXECUTION_READY。
事实 2（缺 authorization → BLOCK）：adapter.evaluate(None) → BLOCK。
事实 3（status 错误 → BLOCK）：adapter.evaluate(非 AUTHORIZATION_GRANTED authorization) → BLOCK。
事实 4（frozen immutable）：RealPromotionExecutionResult 为 frozen dataclass，赋值抛 AttributeError。
事实 5（Controller 不直接 import real promotion 模块）：Controller 不 import canary_real_promotion_execution。
事实 6（RuntimeBoundary 单向依赖）：RuntimeBoundary import real promotion 模块；Controller 不 import。
事实 7（未 wiring → BLOCK）：adapter without gate → BLOCK。
事实 8（无 Finding 创建）：real promotion 模块不 create Finding()。
事实 9（无 bounty）：real promotion 模块不引用外部 bounty 平台。
事实 10（无 filesystem）：real promotion 模块不 import os/json/Path；不读文件。
事实 11（无 network）：real promotion 模块命名空间干净（无 requests/httpx/socket/urllib）。
事实 12（无自动执行）：real promotion 模块不 import PromotionGate 原语；源码无 .promote(/.check_promotable(/.verify(。

禁止：调用 PromotionGate.promote() / check_promotable()；调用 IndependentVerifier.verify()；
创建真实 Finding；import findings.models；write FindingStore；调用 bounty API；触网；读
filesystem；既接 EvidenceBinding；自动执行真实晋级。

RED 证明（实现前运行）：
    ModuleNotFoundError: No module named 'axiom.brain.canary_real_promotion_execution'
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


from axiom.brain.canary_real_promotion_execution import (  # noqa: E402
    PROMOTION_EXECUTION_READY,
    RealPromotionExecutionAdapter,
    RealPromotionExecutionResult,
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
    """占位 PromotionGate 引用（duck typing，非真实 PromotionGate）。"""


def _authorization(**kw) -> HumanAuthorizationDecision:
    base = dict(
        candidate_id="candidate-123",
        status=AUTHORIZATION_GRANTED,
        reason="",
    )
    base.update(kw)
    return HumanAuthorizationDecision(**base)


class RealPromotionExecutionContractTests(unittest.TestCase):
    """Real Promotion Execution Boundary 契约。"""

    def setUp(self) -> None:
        self.gate = _FakeGate()

    # ---- 事实 1：valid authorization + gate available → PROMOTION_EXECUTION_READY ----
    def test_01_valid_allows(self) -> None:
        adapter = RealPromotionExecutionAdapter(promotion_gate=self.gate)
        result = adapter.evaluate(_authorization())
        self.assertEqual(result.execution_status, PROMOTION_EXECUTION_READY)
        self.assertEqual(result.candidate_id, "candidate-123")

    # ---- 事实 2：缺 authorization → BLOCK ----
    def test_02_missing_authorization_blocks(self) -> None:
        adapter = RealPromotionExecutionAdapter(promotion_gate=self.gate)
        result = adapter.evaluate(None)
        self.assertEqual(result.execution_status, "BLOCK")

    # ---- 事实 3：status 错误 → BLOCK ----
    def test_03_wrong_status_blocks(self) -> None:
        adapter = RealPromotionExecutionAdapter(promotion_gate=self.gate)
        result = adapter.evaluate(_authorization(status="BLOCK"))
        self.assertEqual(result.execution_status, "BLOCK")

    # ---- 事实 7：gate unavailable → BLOCK ----
    def test_04_gate_unavailable_blocks(self) -> None:
        adapter = RealPromotionExecutionAdapter(promotion_gate=None)
        result = adapter.evaluate(_authorization())
        self.assertEqual(result.execution_status, "BLOCK")

    # ---- 事实 4：frozen immutable ----
    def test_05_result_immutable(self) -> None:
        adapter = RealPromotionExecutionAdapter(promotion_gate=self.gate)
        result = adapter.evaluate(_authorization())
        with self.assertRaises(AttributeError):
            result.execution_status = "BLOCK"  # type: ignore[misc]

    # ---- 事实 5：Controller 不直接 import real promotion 模块 ----
    def test_06_controller_no_direct_import(self) -> None:
        import axiom.brain.canary_controller as c
        leaked = {"canary_real_promotion_execution", "RealPromotionExecutionAdapter",
                  "RealPromotionExecutionResult", "RealPromotionExecutionRequest"}
        self.assertTrue(leaked.isdisjoint(set(vars(c).keys())),
                        f"controller has real promotion import: {leaked & set(vars(c).keys())}")

    def test_07_controller_delegates(self) -> None:
        controller = CanaryController()
        controller._runtime_boundary = CanaryRuntimeBoundary(
            real_promotion_execution_adapter=RealPromotionExecutionAdapter(promotion_gate=self.gate),
        )
        result = controller.prepare_real_promotion_execution(_authorization())
        self.assertEqual(result.execution_status, PROMOTION_EXECUTION_READY)

    # ---- 事实 6：RuntimeBoundary 单向依赖 ----
    def test_08_runtime_boundary_one_way_dependency(self) -> None:
        import axiom.brain.canary_runtime_boundary as rb
        import axiom.brain.canary_controller as c
        self.assertIn("RealPromotionExecutionAdapter", set(vars(rb).keys()),
                      "runtime boundary must import the real promotion adapter (one-way)")
        self.assertNotIn("canary_real_promotion_execution", set(vars(c).keys()),
                      "controller must NOT import the real promotion module")

    def test_09_runtime_boundary_delegates(self) -> None:
        boundary = CanaryRuntimeBoundary(real_promotion_execution_adapter=RealPromotionExecutionAdapter(promotion_gate=self.gate))
        result = boundary.prepare_real_promotion_execution(_authorization())
        self.assertEqual(result.execution_status, PROMOTION_EXECUTION_READY)

    def test_10_runtime_boundary_no_adapter_blocks(self) -> None:
        boundary = CanaryRuntimeBoundary()
        result = boundary.prepare_real_promotion_execution(_authorization())
        self.assertEqual(result.execution_status, "BLOCK")

    # ---- 事实 8：无 Finding 创建 ----
    def test_11_no_finding_creation(self) -> None:
        import axiom.brain.canary_real_promotion_execution as m
        code_only = _strip_docstrings(inspect.getsource(m))
        self.assertNotIn("Finding(", code_only, "real promotion creates Finding()")
        self.assertNotIn("persist(", code_only, "real promotion calls persist()")
        self.assertNotIn("FindingStore", code_only, "real promotion accesses FindingStore")

    # ---- 事实 9：无 bounty ----
    def test_12_no_bounty_submission(self) -> None:
        import axiom.brain.canary_real_promotion_execution as m
        forbidden = {"requests", "httpx", "socket", "urllib", "submit_bounty"}
        leaked = forbidden & set(vars(m).keys())
        self.assertTrue(not leaked, f"real promotion has bounty submission: {leaked}")
        code_only = _strip_docstrings(inspect.getsource(m))
        self.assertNotIn("submit_bounty(", code_only, "real promotion calls external bounty submission")

    # ---- 事实 10：无 filesystem ----
    def test_13_no_filesystem_access(self) -> None:
        import axiom.brain.canary_real_promotion_execution as m
        for mod in ("os", "json", "Path"):
            self.assertNotIn(mod, set(vars(m).keys()),
                             f"real promotion imports {mod} (filesystem access)")
        code_only = _strip_docstrings(inspect.getsource(m))
        self.assertNotIn("open(", code_only, "real promotion reads a file")
        self.assertNotIn("authorized_canary.json", code_only,
                         "real promotion references configs/local/authorized_canary.json in code")

    # ---- 事实 11：无 network ----
    def test_14_no_network_imports(self) -> None:
        import axiom.brain.canary_real_promotion_execution as m
        forbidden = {"requests", "httpx", "socket", "urllib"}
        self.assertTrue(forbidden.isdisjoint(set(vars(m).keys())),
                        f"real promotion network leaked: {forbidden & set(vars(m).keys())}")

    # ---- 附加：不既接 PromotionGate / IndependentVerifier / findings / EvidenceBinding 原语 ----
    def test_15_no_forbidden_originals_import(self) -> None:
        import axiom.brain.canary_real_promotion_execution as m
        leaked = {"PromotionGate", "IndependentVerifier", "findings", "canary_finding",
                  "FindingStore", "findings.models", "EvidenceBinding", "canary_evidence_binding"}
        self.assertTrue(leaked.isdisjoint(set(vars(m).keys())),
                        f"real promotion imports forbidden originals: {leaked & set(vars(m).keys())}")
        code_only = _strip_docstrings(inspect.getsource(m))
        self.assertNotIn(".promote(", code_only, "real promotion calls PromotionGate.promote()")
        self.assertNotIn(".check_promotable(", code_only, "real promotion calls check_promotable()")
        self.assertNotIn(".verify(", code_only, "real promotion calls IndependentVerifier.verify()")


if __name__ == "__main__":
    unittest.main()
