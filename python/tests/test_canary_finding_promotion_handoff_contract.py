# -*- coding: utf-8 -*-
"""
Finding Promotion Handoff Boundary 契约（AT146-155）。

建立 Finding Promotion Handoff Boundary：FindingPromotionDecision →
FindingPromotionHandoffBoundary → PromotionHandoffRef。

此模块只是交接边界（handoff boundary），不实现 verifier / gate / finding creation / promotion。

严格限制：
  - 不调用 PromotionGate.promote()。
  - 不调用 PromotionGate.check_promotable()。
  - 不调用 IndependentVerifier.verify()。
  - 不 import findings.models。
  - 不创建 Finding。
  - 不修改 gates/*。
  - 不修改 verifier/*。
  - 不进入 bounty submission。

依赖方向（单向，禁止 Controller 直接 import handoff 模块）：
    Controller -> RuntimeBoundary -> FindingPromotionHandoffBoundary

事实 1（PROMOTION_READY -> HANDOFF_READY）：evaluate(ready decision) → PromotionHandoffRef(handoff_status=READY_FOR_EXISTING_PROMOTION_PIPELINE)。
事实 2（缺 decision -> BLOCK）：evaluate(None) → BLOCK。
事实 3（状态错误 -> BLOCK）：evaluate(非 PROMOTION_READY decision) → BLOCK。
事实 4（candidate_id 缺失 -> BLOCK）：evaluate(无 candidate_id decision) → BLOCK。
事实 5（frozen immutable）：PromotionHandoffRef 为 frozen dataclass，赋值抛 AttributeError。
事实 6（Controller 无 handoff import）：Controller 不 import canary_finding_promotion_handoff 模块。
事实 7（RuntimeBoundary 单向依赖）：RuntimeBoundary import handoff；Controller 不 import。
事实 8（无 findings.models import）：handoff 模块不 import findings.models / findings 原语。
事实 9（无 PromotionGate import）：handoff 模块不 import PromotionGate。
事实 10（无 IndependentVerifier import）：handoff 模块不 import IndependentVerifier。
事实 11（无 Finding 创建）：handoff 模块不 create Finding()。
事实 12（无 bounty）：handoff 模块不引用外部 bounty 平台。
事实 13（无 network）：handoff 模块命名空间干净（无 requests/httpx/socket/urllib）。
事实 14（无 filesystem）：handoff 模块不 import os/json/Path；不读文件。

禁止：调用 PromotionGate.promote()/check_promotable()；调用 IndependentVerifier.verify()；
创建 Finding()；修改 gates/* / verifier/*；进入 bounty submission；触网；读 filesystem。

RED 证明（实现前运行）：
    ModuleNotFoundError: No module named 'axiom.brain.canary_finding_promotion_handoff'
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


from axiom.brain.canary_finding_promotion_handoff import (  # noqa: E402
    HANDOFF_READY,
    PromotionHandoffRef,
    FindingPromotionHandoffBoundary,
)
from axiom.brain.canary_finding_promotion import (  # noqa: E402
    PROMOTION_READY,
    FindingPromotionDecision,
)
from axiom.brain.canary_runtime_boundary import CanaryRuntimeBoundary  # noqa: E402
from axiom.brain.canary_controller import CanaryController  # noqa: E402


# ---------------------------------------------------------------------------
# Fixtures（占位引用，非真实对象）
# ---------------------------------------------------------------------------
def _decision(**kw) -> FindingPromotionDecision:
    base = dict(
        candidate_id="candidate-123",
        status=PROMOTION_READY,
        reason="",
        verifier_required=True,
    )
    base.update(kw)
    return FindingPromotionDecision(**base)


class FindingPromotionHandoffContractTests(unittest.TestCase):
    """Finding Promotion Handoff Boundary 契约。"""

    def setUp(self) -> None:
        self.boundary = FindingPromotionHandoffBoundary()

    # ---- 事实 1：PROMOTION_READY -> HANDOFF_READY ----
    def test_01_ready_allows(self) -> None:
        ref = self.boundary.evaluate(_decision())
        self.assertEqual(ref.handoff_status, HANDOFF_READY)
        self.assertEqual(ref.candidate_id, "candidate-123")

    # ---- 事实 2：缺 decision -> BLOCK ----
    def test_02_missing_decision_blocks(self) -> None:
        ref = self.boundary.evaluate(None)
        self.assertEqual(ref.handoff_status, "BLOCK")

    # ---- 事实 3：状态错误 -> BLOCK ----
    def test_03_wrong_status_blocks(self) -> None:
        ref = self.boundary.evaluate(_decision(status="FAILED"))
        self.assertEqual(ref.handoff_status, "BLOCK")

    # ---- 事实 4：candidate_id 缺失 -> BLOCK ----
    def test_04_missing_candidate_id_blocks(self) -> None:
        ref = self.boundary.evaluate(_decision(candidate_id=""))
        self.assertEqual(ref.handoff_status, "BLOCK")

    # ---- 事实 5：frozen immutable ----
    def test_05_ref_immutable(self) -> None:
        ref = self.boundary.evaluate(_decision())
        with self.assertRaises(AttributeError):
            ref.handoff_status = "BLOCK"  # type: ignore[misc]

    # ---- 事实 6：Controller 无 handoff import ----
    def test_06_controller_no_handoff_import(self) -> None:
        import axiom.brain.canary_controller as c
        leaked = {"canary_finding_promotion_handoff", "FindingPromotionHandoffBoundary",
                  "PromotionHandoffRef", "PromotionHandoffRequest"}
        self.assertTrue(leaked.isdisjoint(set(vars(c).keys())),
                        f"controller has handoff import: {leaked & set(vars(c).keys())}")

    def test_07_controller_delegates(self) -> None:
        controller = CanaryController()
        controller._runtime_boundary = CanaryRuntimeBoundary(
            finding_promotion_handoff_boundary=FindingPromotionHandoffBoundary(),
        )
        ref = controller.prepare_promotion_handoff(_decision())
        self.assertEqual(ref.handoff_status, HANDOFF_READY)

    # ---- 事实 7：RuntimeBoundary 单向依赖 ----
    def test_08_runtime_boundary_one_way_dependency(self) -> None:
        import axiom.brain.canary_runtime_boundary as rb
        import axiom.brain.canary_controller as c
        self.assertIn("FindingPromotionHandoffBoundary", set(vars(rb).keys()),
                      "runtime boundary must import the handoff boundary (one-way)")
        self.assertNotIn("canary_finding_promotion_handoff", set(vars(c).keys()),
                      "controller must NOT import the handoff module")

    def test_09_runtime_boundary_delegates(self) -> None:
        boundary = CanaryRuntimeBoundary(finding_promotion_handoff_boundary=FindingPromotionHandoffBoundary())
        ref = boundary.prepare_promotion_handoff(_decision())
        self.assertEqual(ref.handoff_status, HANDOFF_READY)

    def test_10_runtime_boundary_no_boundary_blocks(self) -> None:
        boundary = CanaryRuntimeBoundary()
        ref = boundary.prepare_promotion_handoff(_decision())
        self.assertEqual(ref.handoff_status, "BLOCK")

    # ---- 事实 8：无 findings.models import ----
    def test_11_no_findings_models_import(self) -> None:
        import axiom.brain.canary_finding_promotion_handoff as m
        leaked = {"findings", "canary_finding", "Finding", "FindingStore", "findings.models"}
        self.assertTrue(leaked.isdisjoint(set(vars(m).keys())),
                        f"handoff imports findings: {leaked & set(vars(m).keys())}")

    # ---- 事实 9：无 PromotionGate import ----
    def test_12_no_promotion_gate_import(self) -> None:
        import axiom.brain.canary_finding_promotion_handoff as m
        leaked = {"PromotionGate", "promote", "canary_promotion_gate"}
        self.assertTrue(leaked.isdisjoint(set(vars(m).keys())),
                        f"handoff imports PromotionGate: {leaked & set(vars(m).keys())}")

    # ---- 事实 10：无 IndependentVerifier import ----
    def test_13_no_independent_verifier_import(self) -> None:
        import axiom.brain.canary_finding_promotion_handoff as m
        leaked = {"IndependentVerifier", "verify", "canary_verification"}
        self.assertTrue(leaked.isdisjoint(set(vars(m).keys())),
                        f"handoff imports IndependentVerifier: {leaked & set(vars(m).keys())}")

    # ---- 事实 11：无 Finding 创建 ----
    def test_14_no_finding_creation(self) -> None:
        import axiom.brain.canary_finding_promotion_handoff as m
        code_only = _strip_docstrings(inspect.getsource(m))
        self.assertNotIn("Finding(", code_only, "handoff creates Finding()")
        self.assertNotIn("persist(", code_only, "handoff calls persist()")

    # ---- 事实 12：无 bounty ----
    def test_15_no_bounty_submission(self) -> None:
        import axiom.brain.canary_finding_promotion_handoff as m
        forbidden = {"requests", "httpx", "socket", "urllib", "submit_bounty"}
        leaked = forbidden & set(vars(m).keys())
        self.assertTrue(not leaked, f"handoff has bounty submission: {leaked}")
        code_only = _strip_docstrings(inspect.getsource(m))
        self.assertNotIn("submit_bounty(", code_only, "handoff calls external bounty submission")

    # ---- 事实 13：无 network ----
    def test_16_no_network_imports(self) -> None:
        import axiom.brain.canary_finding_promotion_handoff as m
        forbidden = {"requests", "httpx", "socket", "urllib"}
        self.assertTrue(forbidden.isdisjoint(set(vars(m).keys())),
                        f"handoff network leaked: {forbidden & set(vars(m).keys())}")

    # ---- 事实 14：无 filesystem ----
    def test_17_no_filesystem_access(self) -> None:
        import axiom.brain.canary_finding_promotion_handoff as m
        for mod in ("os", "json", "Path"):
            self.assertNotIn(mod, set(vars(m).keys()),
                             f"handoff imports {mod} (filesystem access)")
        code_only = _strip_docstrings(inspect.getsource(m))
        self.assertNotIn("open(", code_only, "handoff reads a file")
        self.assertNotIn("authorized_canary.json", code_only,
                         "handoff references configs/local/authorized_canary.json in code")


if __name__ == "__main__":
    unittest.main()
