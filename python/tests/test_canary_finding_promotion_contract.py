# -*- coding: utf-8 -*-
"""
Finding Promotion Boundary 契约（AT136-145）。

建立 Finding Promotion Boundary Contract：FindingCandidateRef → FindingPromotionBoundary →
FindingPromotionDecision。PROMOTION_READY != Finding，只表示「具备进入 Finding Promotion 流程的条件」。

严格限制：
  - 不修改 findings/models.py。
  - 不调用 FindingStore。
  - 不创建 Finding 实例。
  - 不触发 Bounty Submission。
  - 不调用 PromotionGate.promote()（本阶段只建立边界，不接入既有 Gate）。
  - 不读取 filesystem。
  - 不触发 Live Canary。

依赖方向（单向，禁止 Controller 直接 import promotion 模块）：
    Controller -> RuntimeBoundary -> FindingPromotionBoundary

事实 1（CANDIDATE_READY → PROMOTION_READY）：evaluate(candidate ref) → FindingPromotionDecision(status=PROMOTION_READY)。
事实 2（缺 candidate → BLOCK）：evaluate(None) → BLOCK。
事实 3（状态错误 → BLOCK）：evaluate(非 CANDIDATE_READY ref) → BLOCK。
事实 4（evidence_ref 缺失 → BLOCK）：evaluate(无 evidence_ref ref) → BLOCK。
事实 5（frozen immutable）：FindingPromotionDecision 为 frozen dataclass，赋值抛 AttributeError。
事实 6（Controller 不 import promotion）：Controller 不 import canary_finding_promotion 模块。
事实 7（RuntimeBoundary 单向依赖）：RuntimeBoundary import promotion；Controller 不 import。
事实 8（无 network）：promotion 模块命名空间干净（无 requests/httpx/socket/urllib）。
事实 9（无 filesystem）：promotion 模块不 import os/json/Path；不读文件。
事实 10（不 import findings.models）：promotion 模块不 import findings.models / findings 原语。
事实 11（不 import PromotionGate）：promotion 模块不 import PromotionGate / promote()。
事实 12（不生成 Finding）：promotion 模块不 create Finding() / persist()。
事实 13（不提交 bounty）：promotion 模块不引用外部 bounty 平台。

禁止：实现真实 FindingStore / 创建 Finding() / persist() / 修改 findings/models.py /
调用 PromotionGate.promote() / 自动提交 bounty / 触发 Live Canary / 修改 EvidenceBinding /
读取 filesystem。

RED 证明（实现前运行）：
    ModuleNotFoundError: No module named 'axiom.brain.canary_finding_promotion'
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


from axiom.brain.canary_finding_promotion import (  # noqa: E402
    PROMOTION_READY,
    FindingPromotionDecision,
    FindingPromotionBoundary,
)
from axiom.brain.canary_finding_projection import (  # noqa: E402
    CANDIDATE_READY,
    FindingCandidateRef,
)
from axiom.brain.canary_runtime_boundary import CanaryRuntimeBoundary  # noqa: E402
from axiom.brain.canary_controller import CanaryController  # noqa: E402


# ---------------------------------------------------------------------------
# Fixtures（占位引用，非真实对象）
# ---------------------------------------------------------------------------
def _candidate_ref(**kw) -> FindingCandidateRef:
    base = dict(
        candidate_id="runtime-123",
        evidence_ref="runtime-123",
        execution_id="runtime-123",
        status=CANDIDATE_READY,
        reason="",
    )
    base.update(kw)
    return FindingCandidateRef(**base)


class FindingPromotionContractTests(unittest.TestCase):
    """Finding Promotion Boundary 契约。"""

    def setUp(self) -> None:
        self.boundary = FindingPromotionBoundary()

    # ---- 事实 1：CANDIDATE_READY → PROMOTION_READY ----
    def test_01_ready_allows(self) -> None:
        decision = self.boundary.evaluate(_candidate_ref())
        self.assertEqual(decision.status, PROMOTION_READY)
        self.assertEqual(decision.candidate_id, "runtime-123")
        self.assertTrue(decision.verifier_required)

    # ---- 事实 2：缺 candidate → BLOCK ----
    def test_02_missing_candidate_blocks(self) -> None:
        decision = self.boundary.evaluate(None)
        self.assertEqual(decision.status, "BLOCK")

    # ---- 事实 3：状态错误 → BLOCK ----
    def test_03_wrong_status_blocks(self) -> None:
        decision = self.boundary.evaluate(_candidate_ref(status="FAILED"))
        self.assertEqual(decision.status, "BLOCK")

    # ---- 事实 4：evidence_ref 缺失 → BLOCK ----
    def test_04_missing_evidence_ref_blocks(self) -> None:
        decision = self.boundary.evaluate(_candidate_ref(evidence_ref=""))
        self.assertEqual(decision.status, "BLOCK")

    # ---- 事实 5：frozen immutable ----
    def test_05_decision_immutable(self) -> None:
        decision = self.boundary.evaluate(_candidate_ref())
        with self.assertRaises(AttributeError):
            decision.status = "BLOCK"  # type: ignore[misc]

    # ---- 事实 6：Controller 不 import promotion ----
    def test_06_controller_no_promotion_import(self) -> None:
        import axiom.brain.canary_controller as c
        leaked = {"canary_finding_promotion", "FindingPromotionBoundary",
                  "FindingPromotionDecision", "FindingPromotionRequest"}
        self.assertTrue(leaked.isdisjoint(set(vars(c).keys())),
                        f"controller has promotion import: {leaked & set(vars(c).keys())}")

    def test_07_controller_delegates(self) -> None:
        controller = CanaryController()
        controller._runtime_boundary = CanaryRuntimeBoundary(
            finding_promotion_boundary=FindingPromotionBoundary(),
        )
        decision = controller.prepare_finding_promotion(_candidate_ref())
        self.assertEqual(decision.status, PROMOTION_READY)

    # ---- 事实 7：RuntimeBoundary 单向依赖 ----
    def test_08_runtime_boundary_one_way_dependency(self) -> None:
        import axiom.brain.canary_runtime_boundary as rb
        import axiom.brain.canary_controller as c
        self.assertIn("FindingPromotionBoundary", set(vars(rb).keys()),
                      "runtime boundary must import the promotion boundary (one-way)")
        self.assertNotIn("canary_finding_promotion", set(vars(c).keys()),
                      "controller must NOT import the promotion module")

    def test_09_runtime_boundary_delegates(self) -> None:
        boundary = CanaryRuntimeBoundary(finding_promotion_boundary=FindingPromotionBoundary())
        decision = boundary.prepare_finding_promotion(_candidate_ref())
        self.assertEqual(decision.status, PROMOTION_READY)

    def test_10_runtime_boundary_no_boundary_blocks(self) -> None:
        boundary = CanaryRuntimeBoundary()
        decision = boundary.prepare_finding_promotion(_candidate_ref())
        self.assertEqual(decision.status, "BLOCK")

    # ---- 事实 8：无 network ----
    def test_11_no_network_imports(self) -> None:
        import axiom.brain.canary_finding_promotion as m
        forbidden = {"requests", "httpx", "socket", "urllib"}
        self.assertTrue(forbidden.isdisjoint(set(vars(m).keys())),
                        f"promotion network leaked: {forbidden & set(vars(m).keys())}")

    # ---- 事实 9：无 filesystem ----
    def test_12_no_filesystem_access(self) -> None:
        import axiom.brain.canary_finding_promotion as m
        for mod in ("os", "json", "Path"):
            self.assertNotIn(mod, set(vars(m).keys()),
                             f"promotion imports {mod} (filesystem access)")
        code_only = _strip_docstrings(inspect.getsource(m))
        self.assertNotIn("open(", code_only, "promotion reads a file")
        self.assertNotIn("authorized_canary.json", code_only,
                         "promotion references configs/local/authorized_canary.json in code")

    # ---- 事实 10：不 import findings.models ----
    def test_13_no_findings_models_import(self) -> None:
        import axiom.brain.canary_finding_promotion as m
        leaked = {"findings", "canary_finding", "Finding", "FindingStore", "findings.models"}
        self.assertTrue(leaked.isdisjoint(set(vars(m).keys())),
                        f"promotion imports findings: {leaked & set(vars(m).keys())}")

    # ---- 事实 11：不 import PromotionGate ----
    def test_14_no_promotion_gate_import(self) -> None:
        import axiom.brain.canary_finding_promotion as m
        leaked = {"PromotionGate", "promote", "canary_promotion_gate"}
        self.assertTrue(leaked.isdisjoint(set(vars(m).keys())),
                        f"promotion imports PromotionGate: {leaked & set(vars(m).keys())}")
        code_only = _strip_docstrings(inspect.getsource(m))
        self.assertNotIn(".promote(", code_only, "promotion calls PromotionGate.promote()")

    # ---- 事实 12：不生成 Finding ----
    def test_15_no_finding_creation(self) -> None:
        import axiom.brain.canary_finding_promotion as m
        code_only = _strip_docstrings(inspect.getsource(m))
        self.assertNotIn("Finding(", code_only, "promotion creates Finding()")
        self.assertNotIn("persist(", code_only, "promotion calls persist()")

    # ---- 事实 13：不提交 bounty ----
    def test_16_no_bounty_submission(self) -> None:
        import axiom.brain.canary_finding_promotion as m
        forbidden = {"requests", "httpx", "socket", "submit_bounty"}
        leaked = forbidden & set(vars(m).keys())
        self.assertTrue(not leaked, f"promotion has bounty submission: {leaked}")
        code_only = _strip_docstrings(inspect.getsource(m))
        self.assertNotIn("submit_bounty(", code_only, "promotion calls external bounty submission")


if __name__ == "__main__":
    unittest.main()
