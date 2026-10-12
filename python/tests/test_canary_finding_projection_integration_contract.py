# -*- coding: utf-8 -*-
"""
Canary Finding Projection Integration 契约（Phase 10-B = Canary Finding Projection Integration Contract）。

复用已有 FindingProjectionBoundary：
CanaryEvidenceCommitResult -> FindingProjectionRequest -> FindingCandidateRef。

原则：
  - 复用已有 FindingProjectionBoundary（不新建 Finding model / 不直接 Finding() / 不直接 FindingStore / 不绕过边界）。
  - Candidate != Finding：只产生投影引用（FindingCandidateRef），不生成正式 Finding。

目标链：
  CanaryEvidenceCommitResult -> FindingProjectionRequest -> FindingCandidateRef。

禁止：新建 Finding model / 直接 Finding() / 直接 FindingStore / 绕过 FindingProjectionBoundary /
提交 bounty / PromotionGate.promote() / IndependentVerifier.verify() / EvidenceStore.write()。

禁止：requests/httpx/socket/urllib / filesystem / Finding() / FindingStore /
submit_bounty / PromotionGate / IndependentVerifier。

依赖方向（单向，禁止 Controller 直接 import canary_finding_projection_integration）：
    Controller -> RuntimeBoundary -> CanaryFindingProjectionAdapter -> FindingProjectionBoundary

事实 1（valid evidence commit → FINDING_PROJECTION_READY）：adapter.project(valid request) → FINDING_PROJECTION_READY。
事实 2（request is None → BLOCK）：adapter.project(None) → BLOCK。
事实 3（evidence_commit_result is None → BLOCK）：adapter.project(evidence_commit_result=None request) → BLOCK。
事实 4（commit_status != EVIDENCE_COMMIT_READY → BLOCK）：adapter.project(wrong commit status) → BLOCK。
事实 5（evidence_commit_ref missing → BLOCK）：adapter.project(evidence_commit_ref=None request) → BLOCK。
事实 6（frozen immutable）：CanaryFindingProjectionResult 为 frozen dataclass，赋值抛 AttributeError。
事实 7（Controller 不直接 import canary_finding_projection_integration）：Controller 不 import 本模块。
事实 8（RuntimeBoundary 单向依赖）：RuntimeBoundary import 本模块；Controller 不 import。
事实 9（RuntimeBoundary 委托）：RuntimeBoundary.prepare_canary_finding_projection 委托 project。
事实 10（adapter 未接线 → BLOCK）：RuntimeBoundary 未配 adapter → BLOCK。
事实 11（无 network）：本模块不 import requests/httpx/socket/urllib。
事实 12（无 filesystem）：本模块不 import os/json/Path；源码无 open(。
事实 13（不创建 Finding）：本模块不 import findings；源码无 Finding(。
事实 14（不直接 FindingStore）：本模块不 import FindingStore；源码无 FindingStore。
事实 15（不提交 bounty）：本模块不引用 submit_bounty / bounty API。
事实 16（不调用 PromotionGate）：本模块不 import PromotionGate；源码无 .promote(。
事实 17（不调用 IndependentVerifier）：本模块不 import IndependentVerifier；源码无 .verify(。

RED 证明（实现前运行）：
    ModuleNotFoundError: No module named 'axiom.brain.canary_finding_projection_integration'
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


from axiom.brain.canary_finding_projection_integration import (  # noqa: E402
    FINDING_PROJECTION_READY,
    FINDING_PROJECTION_BLOCKED,
    CanaryFindingProjectionAdapter,
    CanaryFindingProjectionResult,
)
from axiom.brain.canary_evidence_commit_integration import (  # noqa: E402
    EVIDENCE_COMMIT_READY,
    CanaryEvidenceCommitResult,
)
from axiom.brain.canary_evidence_commit import EvidenceCommitRef  # noqa: E402
from axiom.brain.canary_finding_projection import FindingProjectionBoundary  # noqa: E402
from axiom.brain.canary_runtime_boundary import CanaryRuntimeBoundary  # noqa: E402
from axiom.brain.canary_controller import CanaryController  # noqa: E402


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------
def _commit_ref(status: str = "COMMIT_READY") -> Any:
    return EvidenceCommitRef(
        commit_id="commit-123",
        evidence_ref="ev-123",
        status=status,
        reason="",
    )


def _commit_result(**kw) -> Any:
    base = dict(commit_status=EVIDENCE_COMMIT_READY, evidence_commit_ref=_commit_ref(), reason="")
    base.update(kw)
    return CanaryEvidenceCommitResult(**base)


def _request(evidence_commit_result: Any) -> Any:
    from axiom.brain.canary_finding_projection_integration import CanaryFindingProjectionRequest
    return CanaryFindingProjectionRequest(evidence_commit_result=evidence_commit_result)


class CanaryFindingProjectionAdapterContractTests(unittest.TestCase):
    """Canary Finding Projection Integration 契约。"""

    def setUp(self) -> None:
        # 复用已有 FindingProjectionBoundary（不新建 Finding model / 不直接 Finding() / 不直接 FindingStore）。
        self.finding_projection_boundary = FindingProjectionBoundary()

    # ---- 事实 1：valid evidence commit → FINDING_PROJECTION_READY ----
    def test_01_valid_allows_ready(self) -> None:
        adapter = CanaryFindingProjectionAdapter(finding_projection_boundary=self.finding_projection_boundary)
        result = adapter.project(_request(_commit_result()))
        self.assertEqual(result.projection_status, FINDING_PROJECTION_READY)
        self.assertIsNotNone(result.finding_candidate_ref)

    # ---- 事实 2：request is None → BLOCK ----
    def test_02_missing_request_blocks(self) -> None:
        adapter = CanaryFindingProjectionAdapter(finding_projection_boundary=self.finding_projection_boundary)
        result = adapter.project(None)
        self.assertEqual(result.projection_status, FINDING_PROJECTION_BLOCKED)

    # ---- 事实 3：evidence_commit_result is None → BLOCK ----
    def test_03_missing_evidence_commit_blocks(self) -> None:
        adapter = CanaryFindingProjectionAdapter(finding_projection_boundary=self.finding_projection_boundary)
        result = adapter.project(_request(evidence_commit_result=None))
        self.assertEqual(result.projection_status, FINDING_PROJECTION_BLOCKED)

    # ---- 事实 4：commit_status != EVIDENCE_COMMIT_READY → BLOCK ----
    def test_04_wrong_commit_status_blocks(self) -> None:
        adapter = CanaryFindingProjectionAdapter(finding_projection_boundary=self.finding_projection_boundary)
        result = adapter.project(_request(_commit_result(commit_status="BLOCK")))
        self.assertEqual(result.projection_status, FINDING_PROJECTION_BLOCKED)

    # ---- 事实 5：evidence_commit_ref missing → BLOCK ----
    def test_05_missing_evidence_commit_ref_blocks(self) -> None:
        adapter = CanaryFindingProjectionAdapter(finding_projection_boundary=self.finding_projection_boundary)
        result = adapter.project(_request(_commit_result(evidence_commit_ref=None)))
        self.assertEqual(result.projection_status, FINDING_PROJECTION_BLOCKED)

    # ---- 事实 6：frozen immutable ----
    def test_06_frozen_immutable(self) -> None:
        adapter = CanaryFindingProjectionAdapter(finding_projection_boundary=self.finding_projection_boundary)
        result = adapter.project(_request(_commit_result()))
        with self.assertRaises(AttributeError):
            result.projection_status = "BLOCK"  # type: ignore[misc]

    # ---- 事实 7：Controller 不直接 import canary_finding_projection_integration ----
    def test_07_controller_no_direct_import(self) -> None:
        import axiom.brain.canary_controller as c
        leaked = {"canary_finding_projection_integration", "CanaryFindingProjectionAdapter",
                  "CanaryFindingProjectionResult", "CanaryFindingProjectionRequest"}
        self.assertTrue(leaked.isdisjoint(set(vars(c).keys())),
                        f"controller has canary_finding_projection_integration import: {leaked & set(vars(c).keys())}")

    # ---- 事实 8：RuntimeBoundary 单向依赖 ----
    def test_08_runtime_boundary_one_way_dependency(self) -> None:
        import axiom.brain.canary_runtime_boundary as rb
        import axiom.brain.canary_controller as c
        self.assertIn("CanaryFindingProjectionAdapter", set(vars(rb).keys()),
                      "runtime boundary must import canary_finding_projection_integration (one-way)")
        self.assertNotIn("canary_finding_projection_integration", set(vars(c).keys()),
                      "controller must NOT import canary_finding_projection_integration")

    # ---- 事实 9：RuntimeBoundary 委托 ----
    def test_09_runtime_boundary_delegates(self) -> None:
        boundary = CanaryRuntimeBoundary(
            canary_finding_projection_adapter=CanaryFindingProjectionAdapter(finding_projection_boundary=self.finding_projection_boundary))
        result = boundary.prepare_canary_finding_projection(_request(_commit_result()))
        self.assertEqual(result.projection_status, FINDING_PROJECTION_READY)

    # ---- 事实 10：adapter 未接线 → BLOCK ----
    def test_10_runtime_boundary_unwired_blocks(self) -> None:
        boundary = CanaryRuntimeBoundary()
        result = boundary.prepare_canary_finding_projection(_request(_commit_result()))
        self.assertEqual(result.projection_status, FINDING_PROJECTION_BLOCKED)

    # ---- 事实 11：无 network ----
    def test_11_no_network(self) -> None:
        import axiom.brain.canary_finding_projection_integration as m
        forbidden = {"requests", "httpx", "socket", "urllib"}
        self.assertTrue(forbidden.isdisjoint(set(vars(m).keys())),
                        f"module network leaked: {forbidden & set(vars(m).keys())}")

    # ---- 事实 12：无 filesystem ----
    def test_12_no_filesystem(self) -> None:
        import axiom.brain.canary_finding_projection_integration as m
        for mod in ("os", "json", "Path"):
            self.assertNotIn(mod, set(vars(m).keys()), f"module imports {mod} (filesystem)")
        code_only = _strip_docstrings(inspect.getsource(m))
        self.assertNotIn("open(", code_only, "module reads a file")
        self.assertNotIn("authorized_canary.json", code_only,
                         "module references configs/local/authorized_canary.json in code")

    # ---- 事实 13：不创建 Finding ----
    def test_13_no_finding(self) -> None:
        import axiom.brain.canary_finding_projection_integration as m
        self.assertNotIn("findings", set(vars(m).keys()), "module imports findings")
        code_only = _strip_docstrings(inspect.getsource(m))
        self.assertNotIn("Finding(", code_only, "module creates Finding() directly")
        self.assertNotIn("FindingStore", code_only, "module references FindingStore")

    # ---- 事实 14：不直接 FindingStore ----
    def test_14_no_finding_store(self) -> None:
        import axiom.brain.canary_finding_projection_integration as m
        self.assertNotIn("FindingStore", set(vars(m).keys()), "module imports FindingStore")
        code_only = _strip_docstrings(inspect.getsource(m))
        self.assertNotIn("FindingStore", code_only, "module references FindingStore")

    # ---- 事实 15：不提交 bounty ----
    def test_15_no_bounty(self) -> None:
        import axiom.brain.canary_finding_projection_integration as m
        forbidden = {"requests", "httpx", "socket", "urllib", "submit_bounty", "os", "json", "Path"}
        self.assertTrue(forbidden.isdisjoint(set(vars(m).keys())),
                        f"module bounty/fs leaked: {forbidden & set(vars(m).keys())}")
        code_only = _strip_docstrings(inspect.getsource(m))
        self.assertNotIn("submit_bounty(", code_only, "module calls external bounty submission")

    # ---- 事实 16：不调用 PromotionGate ----
    def test_16_no_promotion_gate(self) -> None:
        import axiom.brain.canary_finding_projection_integration as m
        self.assertNotIn("PromotionGate", set(vars(m).keys()), "module imports PromotionGate")
        code_only = _strip_docstrings(inspect.getsource(m))
        self.assertNotIn(".promote(", code_only, "module calls PromotionGate.promote()")

    # ---- 事实 17：不调用 IndependentVerifier ----
    def test_17_no_independent_verifier(self) -> None:
        import axiom.brain.canary_finding_projection_integration as m
        self.assertNotIn("IndependentVerifier", set(vars(m).keys()), "module imports IndependentVerifier")
        code_only = _strip_docstrings(inspect.getsource(m))
        self.assertNotIn(".verify(", code_only, "module calls IndependentVerifier.verify()")


if __name__ == "__main__":
    unittest.main()
