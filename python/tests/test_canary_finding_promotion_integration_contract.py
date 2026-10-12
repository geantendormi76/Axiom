# -*- coding: utf-8 -*-
"""
Canary Finding Promotion Integration 契约（Phase 10-C = Canary Finding Promotion Integration Contract）。

复用已有 FindingPromotionBoundary：
FindingCandidateRef -> FindingPromotionRequest -> FindingPromotionDecision。

原则：
  - 复用已有 FindingPromotionBoundary（不新建 Finding model / 不直接 Finding() / 不直接 FindingStore / 不绕过边界）。
  - PROMOTION_READY != Finding：只产生裁决（FindingPromotionDecision），不创建真实 Finding。

目标链：
  FindingCandidateRef -> FindingPromotionRequest -> FindingPromotionDecision。

禁止：新建 Finding model / 直接 Finding() / 直接 FindingStore / 绕过 FindingPromotionBoundary /
提交 bounty / PromotionGate.promote() / IndependentVerifier.verify() / FindingStore.write() / live target。

禁止：requests/httpx/socket/urllib / filesystem / Finding() / FindingStore / submit_bounty /
PromotionGate / IndependentVerifier。

依赖方向（单向，禁止 Controller 直接 import canary_finding_promotion_integration）：
    Controller -> RuntimeBoundary -> CanaryFindingPromotionAdapter -> FindingPromotionBoundary

事实 1（valid candidate → PROMOTION_READY）：adapter.promote_candidate(valid request) → PROMOTION_READY。
事实 2（request is None → BLOCK）：adapter.promote_candidate(None) → BLOCK。
事实 3（finding_candidate_ref missing → BLOCK）：adapter.promote_candidate(candidate=None request) → BLOCK。
事实 4（candidate invalid → BLOCK）：adapter.promote_candidate(invalid candidate) → BLOCK。
事实 5（frozen immutable）：CanaryFindingPromotionResult 为 frozen dataclass，赋值抛 AttributeError。
事实 6（Controller 不直接 import canary_finding_promotion_integration）：Controller 不 import 本模块。
事实 7（RuntimeBoundary 单向依赖）：RuntimeBoundary import 本模块；Controller 不 import。
事实 8（RuntimeBoundary 委托）：RuntimeBoundary.prepare_canary_finding_promotion 委托 promote_candidate。
事实 9（adapter 未接线 → BLOCK）：RuntimeBoundary 未配 adapter → BLOCK。
事实 10（不调用 PromotionGate.promote()）：本模块不 import PromotionGate；源码无 .promote(。
事实 11（不创建 Finding）：本模块不 import findings；源码无 Finding(。
事实 12（不直接 FindingStore）：本模块不 import FindingStore；源码无 FindingStore。
事实 13（不提交 bounty）：本模块不引用 submit_bounty / bounty API。
事实 14（无 network）：本模块不 import requests/httpx/socket/urllib。
事实 15（无 filesystem）：本模块不 import os/json/Path；源码无 open(。
事实 16（不调用 IndependentVerifier）：本模块不 import IndependentVerifier；源码无 .verify(。

RED 证明（实现前运行）：
    ModuleNotFoundError: No module named 'axiom.brain.canary_finding_promotion_integration'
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


from axiom.brain.canary_finding_promotion_integration import (  # noqa: E402
    PROMOTION_READY,
    PROMOTION_BLOCKED,
    CanaryFindingPromotionAdapter,
    CanaryFindingPromotionResult,
)
from axiom.brain.canary_finding_projection import FindingCandidateRef  # noqa: E402
from axiom.brain.canary_finding_promotion import FindingPromotionBoundary  # noqa: E402
from axiom.brain.canary_runtime_boundary import CanaryRuntimeBoundary  # noqa: E402
from axiom.brain.canary_controller import CanaryController  # noqa: E402


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------
def _candidate_ref(status: str = "CANDIDATE_READY") -> Any:
    return FindingCandidateRef(
        candidate_id="cand-123",
        evidence_ref="ev-123",
        execution_id="exec-123",
        status=status,
        reason="",
    )


def _request(finding_candidate_ref: Any) -> Any:
    from axiom.brain.canary_finding_promotion_integration import CanaryFindingPromotionRequest
    return CanaryFindingPromotionRequest(finding_candidate_ref=finding_candidate_ref)


class CanaryFindingPromotionAdapterContractTests(unittest.TestCase):
    """Canary Finding Promotion Integration 契约。"""

    def setUp(self) -> None:
        # 复用已有 FindingPromotionBoundary（不新建 Finding model / 不直接 Finding() / 不直接 FindingStore）。
        self.finding_promotion_boundary = FindingPromotionBoundary()

    # ---- 事实 1：valid candidate → PROMOTION_READY ----
    def test_01_valid_allows_ready(self) -> None:
        adapter = CanaryFindingPromotionAdapter(finding_promotion_boundary=self.finding_promotion_boundary)
        result = adapter.promote_candidate(_request(_candidate_ref()))
        self.assertEqual(result.promotion_status, PROMOTION_READY)
        self.assertIsNotNone(result.finding_promotion_decision)

    # ---- 事实 2：request is None → BLOCK ----
    def test_02_missing_request_blocks(self) -> None:
        adapter = CanaryFindingPromotionAdapter(finding_promotion_boundary=self.finding_promotion_boundary)
        result = adapter.promote_candidate(None)
        self.assertEqual(result.promotion_status, PROMOTION_BLOCKED)

    # ---- 事实 3：finding_candidate_ref missing → BLOCK ----
    def test_03_missing_candidate_blocks(self) -> None:
        adapter = CanaryFindingPromotionAdapter(finding_promotion_boundary=self.finding_promotion_boundary)
        result = adapter.promote_candidate(_request(finding_candidate_ref=None))
        self.assertEqual(result.promotion_status, PROMOTION_BLOCKED)

    # ---- 事实 4：candidate invalid → BLOCK ----
    def test_04_invalid_candidate_blocks(self) -> None:
        adapter = CanaryFindingPromotionAdapter(finding_promotion_boundary=self.finding_promotion_boundary)
        result = adapter.promote_candidate(_request(_candidate_ref(status="BLOCK")))
        self.assertEqual(result.promotion_status, PROMOTION_BLOCKED)

    # ---- 事实 5：frozen immutable ----
    def test_05_frozen_immutable(self) -> None:
        adapter = CanaryFindingPromotionAdapter(finding_promotion_boundary=self.finding_promotion_boundary)
        result = adapter.promote_candidate(_request(_candidate_ref()))
        with self.assertRaises(AttributeError):
            result.promotion_status = "BLOCK"  # type: ignore[misc]

    # ---- 事实 6：Controller 不直接 import canary_finding_promotion_integration ----
    def test_06_controller_no_direct_import(self) -> None:
        import axiom.brain.canary_controller as c
        leaked = {"canary_finding_promotion_integration", "CanaryFindingPromotionAdapter",
                  "CanaryFindingPromotionResult", "CanaryFindingPromotionRequest"}
        self.assertTrue(leaked.isdisjoint(set(vars(c).keys())),
                        f"controller has canary_finding_promotion_integration import: {leaked & set(vars(c).keys())}")

    # ---- 事实 7：RuntimeBoundary 单向依赖 ----
    def test_07_runtime_boundary_one_way_dependency(self) -> None:
        import axiom.brain.canary_runtime_boundary as rb
        import axiom.brain.canary_controller as c
        self.assertIn("CanaryFindingPromotionAdapter", set(vars(rb).keys()),
                      "runtime boundary must import canary_finding_promotion_integration (one-way)")
        self.assertNotIn("canary_finding_promotion_integration", set(vars(c).keys()),
                      "controller must NOT import canary_finding_promotion_integration")

    # ---- 事实 8：RuntimeBoundary 委托 ----
    def test_08_runtime_boundary_delegates(self) -> None:
        boundary = CanaryRuntimeBoundary(
            canary_finding_promotion_adapter=CanaryFindingPromotionAdapter(finding_promotion_boundary=self.finding_promotion_boundary))
        result = boundary.prepare_canary_finding_promotion(_request(_candidate_ref()))
        self.assertEqual(result.promotion_status, PROMOTION_READY)

    # ---- 事实 9：adapter 未接线 → BLOCK ----
    def test_09_runtime_boundary_unwired_blocks(self) -> None:
        boundary = CanaryRuntimeBoundary()
        result = boundary.prepare_canary_finding_promotion(_request(_candidate_ref()))
        self.assertEqual(result.promotion_status, PROMOTION_BLOCKED)

    # ---- 事实 10：不调用 PromotionGate.promote() ----
    def test_10_no_promotion_gate(self) -> None:
        import axiom.brain.canary_finding_promotion_integration as m
        self.assertNotIn("PromotionGate", set(vars(m).keys()), "module imports PromotionGate")
        code_only = _strip_docstrings(inspect.getsource(m))
        self.assertNotIn(".promote(", code_only, "module calls PromotionGate.promote()")

    # ---- 事实 11：不创建 Finding ----
    def test_11_no_finding(self) -> None:
        import axiom.brain.canary_finding_promotion_integration as m
        self.assertNotIn("findings", set(vars(m).keys()), "module imports findings")
        code_only = _strip_docstrings(inspect.getsource(m))
        self.assertNotIn("Finding(", code_only, "module creates Finding() directly")
        self.assertNotIn("FindingStore", code_only, "module references FindingStore")

    # ---- 事实 12：不直接 FindingStore ----
    def test_12_no_finding_store(self) -> None:
        import axiom.brain.canary_finding_promotion_integration as m
        self.assertNotIn("FindingStore", set(vars(m).keys()), "module imports FindingStore")
        code_only = _strip_docstrings(inspect.getsource(m))
        self.assertNotIn("FindingStore", code_only, "module references FindingStore")

    # ---- 事实 13：不提交 bounty ----
    def test_13_no_bounty(self) -> None:
        import axiom.brain.canary_finding_promotion_integration as m
        forbidden = {"requests", "httpx", "socket", "urllib", "submit_bounty", "os", "json", "Path"}
        self.assertTrue(forbidden.isdisjoint(set(vars(m).keys())),
                        f"module bounty/fs leaked: {forbidden & set(vars(m).keys())}")
        code_only = _strip_docstrings(inspect.getsource(m))
        self.assertNotIn("submit_bounty(", code_only, "module calls external bounty submission")

    # ---- 事实 14：无 network ----
    def test_14_no_network(self) -> None:
        import axiom.brain.canary_finding_promotion_integration as m
        forbidden = {"requests", "httpx", "socket", "urllib"}
        self.assertTrue(forbidden.isdisjoint(set(vars(m).keys())),
                        f"module network leaked: {forbidden & set(vars(m).keys())}")

    # ---- 事实 15：无 filesystem ----
    def test_15_no_filesystem(self) -> None:
        import axiom.brain.canary_finding_promotion_integration as m
        for mod in ("os", "json", "Path"):
            self.assertNotIn(mod, set(vars(m).keys()), f"module imports {mod} (filesystem)")
        code_only = _strip_docstrings(inspect.getsource(m))
        self.assertNotIn("open(", code_only, "module reads a file")
        self.assertNotIn("authorized_canary.json", code_only,
                         "module references configs/local/authorized_canary.json in code")

    # ---- 事实 16：不调用 IndependentVerifier ----
    def test_16_no_independent_verifier(self) -> None:
        import axiom.brain.canary_finding_promotion_integration as m
        self.assertNotIn("IndependentVerifier", set(vars(m).keys()), "module imports IndependentVerifier")
        code_only = _strip_docstrings(inspect.getsource(m))
        self.assertNotIn(".verify(", code_only, "module calls IndependentVerifier.verify()")


if __name__ == "__main__":
    unittest.main()
