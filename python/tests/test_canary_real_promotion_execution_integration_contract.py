# -*- coding: utf-8 -*-
"""
Canary Real Promotion Execution Integration 契约（Phase 11-C = Canary Real Promotion Execution Integration Contract）。

复用已有 RealPromotionExecutionAdapter：
HumanAuthorizationDecision → RealPromotionExecutionRequest → RealPromotionExecutionResult。

原则：
  - 复用已有 RealPromotionExecutionAdapter（不新建 execution 引擎 / 不新建 PromotionGate / 不新建 verifier / 不新建 Finding）。
  - execution 只是真实晋级前的就绪连接契约（RealPromotionExecutionResult），不执行真实晋级。

目标链：
  HumanAuthorizationDecision → RealPromotionExecutionRequest → RealPromotionExecutionResult。

禁止：新建 execution 引擎 / 新建 PromotionGate / 新建 verifier / 新建 Finding / 新建 EvidenceStore / 绕过 RealPromotionExecutionAdapter /
进入 Bounty Submission / PromotionGate.promote() / IndependentVerifier.verify() / BountySubmissionPackage / live target。

禁止：requests/httpx/socket/urllib / filesystem / Finding() / FindingStore / submit_bounty /
PromotionGate / IndependentVerifier。

依赖方向（单向，禁止 Controller 直接 import canary_real_promotion_execution_integration）：
    Controller → RuntimeBoundary → CanaryRealPromotionExecutionAdapter → RealPromotionExecutionAdapter

事实 1（valid authorization → REAL_PROMOTION_EXECUTION_READY）：adapter.execute(valid request) → REAL_PROMOTION_EXECUTION_READY。
事实 2（request missing → REAL_PROMOTION_EXECUTION_BLOCKED）：adapter.execute(None) → REAL_PROMOTION_EXECUTION_BLOCKED。
事实 3（authorization decision missing → REAL_PROMOTION_EXECUTION_BLOCKED）：adapter.execute(decision=None request) → REAL_PROMOTION_EXECUTION_BLOCKED。
事实 4（authorization status invalid → REAL_PROMOTION_EXECUTION_BLOCKED）：adapter.execute(invalid status) → REAL_PROMOTION_EXECUTION_BLOCKED。
事实 5（adapter missing → REAL_PROMOTION_EXECUTION_BLOCKED）：adapter 未配 RealPromotionExecutionAdapter → REAL_PROMOTION_EXECUTION_BLOCKED。
事实 6（execution receipt missing → REAL_PROMOTION_EXECUTION_BLOCKED）：existing adapter 返回 REAL_PROMOTION_EXECUTION_BLOCKED（gate unavailable）→ REAL_PROMOTION_EXECUTION_BLOCKED。
事实 7（frozen immutable）：CanaryRealPromotionExecutionResult 为 frozen dataclass，赋值抛 AttributeError。
事实 8（Controller 不直接 import canary_real_promotion_execution_integration）：Controller 不 import 本模块。
事实 9（RuntimeBoundary 单向依赖）：RuntimeBoundary import 本模块；Controller 不 import。
事实 10（RuntimeBoundary 委托）：RuntimeBoundary.prepare_canary_real_promotion_execution 委托 execute。
事实 11（RuntimeBoundary 未接线 → REAL_PROMOTION_EXECUTION_BLOCKED）：RuntimeBoundary 未配 adapter → REAL_PROMOTION_EXECUTION_BLOCKED。
事实 12（无 network）：本模块不 import requests/httpx/socket/urllib。
事实 13（无 filesystem）：本模块不 import os/json/Path；源码无 open(。
事实 14（不创建 Finding）：本模块不 import findings；源码无 Finding(。
事实 15（不访问 FindingStore）：本模块不引用 FindingStore。
事实 16（不提交 bounty）：本模块不引用 submit_bounty / BountySubmissionPackage。
事实 17（不调用 PromotionGate.promote()）：本模块不 import PromotionGate；源码无 .promote(。
事实 18（不调用 IndependentVerifier.verify()）：本模块不 import IndependentVerifier；源码无 .verify(。

RED 证明（实现前运行）：
    ModuleNotFoundError: No module named 'axiom.brain.canary_real_promotion_execution_integration'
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


from axiom.brain.canary_real_promotion_execution_integration import (  # noqa: E402
    REAL_PROMOTION_EXECUTION_READY,
    REAL_PROMOTION_EXECUTION_BLOCKED,
    CanaryRealPromotionExecutionAdapter,
    CanaryRealPromotionExecutionResult,
)
from axiom.brain.canary_real_promotion_execution import RealPromotionExecutionAdapter  # noqa: E402
from axiom.brain.canary_human_authorization import HumanAuthorizationDecision  # noqa: E402
from axiom.brain.canary_runtime_boundary import CanaryRuntimeBoundary  # noqa: E402
from axiom.brain.canary_controller import CanaryController  # noqa: E402


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------
def _decision(status: str = "AUTHORIZATION_GRANTED") -> Any:
    return HumanAuthorizationDecision(
        candidate_id="cand-123",
        status=status,
        reason="",
    )


def _request(human_authorization_decision: Any) -> Any:
    from axiom.brain.canary_real_promotion_execution_integration import CanaryRealPromotionExecutionRequest
    return CanaryRealPromotionExecutionRequest(human_authorization_decision=human_authorization_decision)


class CanaryRealPromotionExecutionAdapterContractTests(unittest.TestCase):
    """Canary Real Promotion Execution Integration 契约。"""

    def setUp(self) -> None:
        # 复用已有 RealPromotionExecutionAdapter（promotion_gate 注入；duck typing）。
        self.real_adapter = RealPromotionExecutionAdapter(promotion_gate=object())

    # ---- 事实 1：valid authorization → REAL_PROMOTION_EXECUTION_READY ----
    def test_01_valid_allows_ready(self) -> None:
        adapter = CanaryRealPromotionExecutionAdapter(real_promotion_execution_adapter=self.real_adapter)
        result = adapter.execute(_request(_decision()))
        self.assertEqual(result.execution_status, REAL_PROMOTION_EXECUTION_READY)
        self.assertIsNotNone(result.real_promotion_execution_result)

    # ---- 事实 2：request missing → REAL_PROMOTION_EXECUTION_BLOCKED ----
    def test_02_missing_request_blocks(self) -> None:
        adapter = CanaryRealPromotionExecutionAdapter(real_promotion_execution_adapter=self.real_adapter)
        result = adapter.execute(None)
        self.assertEqual(result.execution_status, REAL_PROMOTION_EXECUTION_BLOCKED)

    # ---- 事实 3：authorization decision missing → REAL_PROMOTION_EXECUTION_BLOCKED ----
    def test_03_missing_authorization_blocks(self) -> None:
        adapter = CanaryRealPromotionExecutionAdapter(real_promotion_execution_adapter=self.real_adapter)
        result = adapter.execute(_request(human_authorization_decision=None))
        self.assertEqual(result.execution_status, REAL_PROMOTION_EXECUTION_BLOCKED)

    # ---- 事实 4：authorization status invalid → REAL_PROMOTION_EXECUTION_BLOCKED ----
    def test_04_invalid_authorization_status_blocks(self) -> None:
        adapter = CanaryRealPromotionExecutionAdapter(real_promotion_execution_adapter=self.real_adapter)
        result = adapter.execute(_request(_decision(status="AUTHORIZATION_BLOCKED")))
        self.assertEqual(result.execution_status, REAL_PROMOTION_EXECUTION_BLOCKED)

    # ---- 事实 5：adapter missing → REAL_PROMOTION_EXECUTION_BLOCKED ----
    def test_05_adapter_missing_blocks(self) -> None:
        adapter = CanaryRealPromotionExecutionAdapter(real_promotion_execution_adapter=None)
        result = adapter.execute(_request(_decision()))
        self.assertEqual(result.execution_status, REAL_PROMOTION_EXECUTION_BLOCKED)

    # ---- 事实 6：execution receipt missing → REAL_PROMOTION_EXECUTION_BLOCKED（gate unavailable）----
    def test_06_execution_receipt_missing_blocks(self) -> None:
        unavailable_adapter = RealPromotionExecutionAdapter(promotion_gate=None)
        adapter = CanaryRealPromotionExecutionAdapter(real_promotion_execution_adapter=unavailable_adapter)
        result = adapter.execute(_request(_decision()))
        self.assertEqual(result.execution_status, REAL_PROMOTION_EXECUTION_BLOCKED)

    # ---- 事实 7：frozen immutable ----
    def test_07_frozen_immutable(self) -> None:
        adapter = CanaryRealPromotionExecutionAdapter(real_promotion_execution_adapter=self.real_adapter)
        result = adapter.execute(_request(_decision()))
        with self.assertRaises(AttributeError):
            result.execution_status = "REAL_PROMOTION_EXECUTION_BLOCKED"  # type: ignore[misc]

    # ---- 事实 8：Controller 不直接 import canary_real_promotion_execution_integration ----
    def test_08_controller_no_direct_import(self) -> None:
        import axiom.brain.canary_controller as c
        leaked = {"canary_real_promotion_execution_integration", "CanaryRealPromotionExecutionAdapter",
                  "CanaryRealPromotionExecutionResult", "CanaryRealPromotionExecutionRequest"}
        self.assertTrue(leaked.isdisjoint(set(vars(c).keys())),
                        f"controller has canary_real_promotion_execution_integration import: {leaked & set(vars(c).keys())}")

    # ---- 事实 9：RuntimeBoundary 单向依赖 ----
    def test_09_runtime_boundary_one_way_dependency(self) -> None:
        import axiom.brain.canary_runtime_boundary as rb
        import axiom.brain.canary_controller as c
        self.assertIn("CanaryRealPromotionExecutionAdapter", set(vars(rb).keys()),
                      "runtime boundary must import canary_real_promotion_execution_integration (one-way)")
        self.assertNotIn("canary_real_promotion_execution_integration", set(vars(c).keys()),
                      "controller must NOT import canary_real_promotion_execution_integration")

    # ---- 事实 10：RuntimeBoundary 委托 ----
    def test_10_runtime_boundary_delegates(self) -> None:
        boundary = CanaryRuntimeBoundary(
            canary_real_promotion_execution_adapter=CanaryRealPromotionExecutionAdapter(real_promotion_execution_adapter=self.real_adapter))
        result = boundary.prepare_canary_real_promotion_execution(_request(_decision()))
        self.assertEqual(result.execution_status, REAL_PROMOTION_EXECUTION_READY)

    # ---- 事实 11：RuntimeBoundary 未接线 → REAL_PROMOTION_EXECUTION_BLOCKED ----
    def test_11_runtime_boundary_unwired_blocks(self) -> None:
        boundary = CanaryRuntimeBoundary()
        result = boundary.prepare_canary_real_promotion_execution(_request(_decision()))
        self.assertEqual(result.execution_status, REAL_PROMOTION_EXECUTION_BLOCKED)

    # ---- 事实 12：无 network ----
    def test_12_no_network(self) -> None:
        import axiom.brain.canary_real_promotion_execution_integration as m
        forbidden = {"requests", "httpx", "socket", "urllib"}
        self.assertTrue(forbidden.isdisjoint(set(vars(m).keys())),
                        f"module network leaked: {forbidden & set(vars(m).keys())}")

    # ---- 事实 13：无 filesystem ----
    def test_13_no_filesystem(self) -> None:
        import axiom.brain.canary_real_promotion_execution_integration as m
        for mod in ("os", "json", "Path"):
            self.assertNotIn(mod, set(vars(m).keys()), f"module imports {mod} (filesystem)")
        code_only = _strip_docstrings(inspect.getsource(m))
        self.assertNotIn("open(", code_only, "module reads a file")
        self.assertNotIn("authorized_canary.json", code_only,
                         "module references configs/local/authorized_canary.json in code")

    # ---- 事实 14：不创建 Finding ----
    def test_14_no_finding(self) -> None:
        import axiom.brain.canary_real_promotion_execution_integration as m
        self.assertNotIn("findings", set(vars(m).keys()), "module imports findings")
        code_only = _strip_docstrings(inspect.getsource(m))
        self.assertNotIn("Finding(", code_only, "module creates Finding() directly")
        self.assertNotIn("FindingStore", code_only, "module references FindingStore")

    # ---- 事实 15：不访问 FindingStore ----
    def test_15_no_finding_store(self) -> None:
        import axiom.brain.canary_real_promotion_execution_integration as m
        code_only = _strip_docstrings(inspect.getsource(m))
        self.assertNotIn("FindingStore", code_only, "module accesses FindingStore")
        self.assertNotIn("Finding(", code_only, "module creates Finding() directly")

    # ---- 事实 16：不提交 bounty ----
    def test_16_no_bounty(self) -> None:
        import axiom.brain.canary_real_promotion_execution_integration as m
        forbidden = {"requests", "httpx", "socket", "urllib", "submit_bounty"}
        self.assertTrue(forbidden.isdisjoint(set(vars(m).keys())),
                        f"module bounty leaked: {forbidden & set(vars(m).keys())}")
        code_only = _strip_docstrings(inspect.getsource(m))
        self.assertNotIn("submit_bounty(", code_only, "module calls external bounty submission")
        self.assertNotIn("BountySubmissionPackage", code_only, "module references BountySubmissionPackage")

    # ---- 事实 17：不调用 PromotionGate.promote() ----
    def test_17_no_promotion_gate(self) -> None:
        import axiom.brain.canary_real_promotion_execution_integration as m
        self.assertNotIn("PromotionGate", set(vars(m).keys()), "module imports PromotionGate")
        code_only = _strip_docstrings(inspect.getsource(m))
        self.assertNotIn(".promote(", code_only, "module calls PromotionGate.promote()")

    # ---- 事实 18：不调用 IndependentVerifier.verify() ----
    def test_18_no_independent_verifier(self) -> None:
        import axiom.brain.canary_real_promotion_execution_integration as m
        self.assertNotIn("IndependentVerifier", set(vars(m).keys()), "module imports IndependentVerifier")
        code_only = _strip_docstrings(inspect.getsource(m))
        self.assertNotIn(".verify(", code_only, "module calls IndependentVerifier.verify()")


if __name__ == "__main__":
    unittest.main()
