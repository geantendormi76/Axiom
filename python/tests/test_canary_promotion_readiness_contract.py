# -*- coding: utf-8 -*-
"""
Promotion Handoff Verification Boundary 契约（AT156-165）。

建立 Promotion Readiness Boundary：PromotionHandoffRef → PromotionReadinessValidator →
PromotionReadinessReceipt。

此模块只是就绪性校验边界（readiness boundary），不实现 verifier / gate / finding creation / promotion。

严格限制：
  - 不 import PromotionGate。
  - 不 import IndependentVerifier。
  - 不 import findings.models。
  - 不 import EvidenceBinding。
  - 不创建 Finding。
  - 不进入 bounty submission。
  - 不读取 filesystem。
  - 不触网。
  - 不触发 real canary。

依赖方向（单向，禁止 Controller 直接 import readiness 模块）：
    Controller -> RuntimeBoundary -> PromotionReadinessValidator

事实 1（HANDOFF_READY -> READY）：validate(ready handoff) → PromotionReadinessReceipt(status=READY_FOR_PROMOTION_PIPELINE)。
事实 2（缺 handoff -> BLOCK）：validate(None) → BLOCK。
事实 3（状态错误 -> BLOCK）：validate(非 READY_FOR_EXISTING_PROMOTION_PIPELINE handoff) → BLOCK。
事实 4（candidate_id 缺失 -> BLOCK）：validate(无 candidate_id handoff) → BLOCK。
事实 5（frozen immutable）：PromotionReadinessReceipt 为 frozen dataclass，赋值抛 AttributeError。
事实 6（Controller 无 readiness 依赖）：Controller 不 import canary_promotion_readiness 模块。
事实 7（RuntimeBoundary 单向依赖）：RuntimeBoundary import readiness；Controller 不 import。
事实 8（无 PromotionGate import）：readiness 模块不 import PromotionGate。
事实 9（无 IndependentVerifier import）：readiness 模块不 import IndependentVerifier。
事实 10（无 findings.models import）：readiness 模块不 import findings.models / findings 原语。
事实 11（无 EvidenceBinding import）：readiness 模块不 import EvidenceBinding。
事实 12（无 Finding 创建）：readiness 模块不 create Finding()。
事实 13（无 bounty）：readiness 模块不引用外部 bounty 平台。
事实 14（无 network）：readiness 模块命名空间干净（无 requests/httpx/socket/urllib）。
事实 15（无 filesystem）：readiness 模块不 import os/json/Path；不读文件。

禁止：调用 PromotionGate/promote()/check_promotable()；调用 IndependentVerifier/verify()；
创建 Finding()；修改 gates/* / verifier/* / findings/models.py；进入 bounty submission；
触网；读 filesystem；触发 real canary。

RED 证明（实现前运行）：
    ModuleNotFoundError: No module named 'axiom.brain.canary_promotion_readiness'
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


from axiom.brain.canary_promotion_readiness import (  # noqa: E402
    PROMOTION_READY,
    PromotionReadinessReceipt,
    PromotionReadinessValidator,
)
from axiom.brain.canary_finding_promotion_handoff import (  # noqa: E402
    HANDOFF_READY,
    PromotionHandoffRef,
)
from axiom.brain.canary_runtime_boundary import CanaryRuntimeBoundary  # noqa: E402
from axiom.brain.canary_controller import CanaryController  # noqa: E402


# ---------------------------------------------------------------------------
# Fixtures（占位引用，非真实对象）
# ---------------------------------------------------------------------------
def _handoff_ref(**kw) -> PromotionHandoffRef:
    base = dict(
        candidate_id="candidate-123",
        handoff_status=HANDOFF_READY,
        reason="",
    )
    base.update(kw)
    return PromotionHandoffRef(**base)


class PromotionReadinessContractTests(unittest.TestCase):
    """Promotion Readiness Boundary 契约。"""

    def setUp(self) -> None:
        self.validator = PromotionReadinessValidator()

    # ---- 事实 1：HANDOFF_READY -> READY ----
    def test_01_ready_allows(self) -> None:
        receipt = self.validator.validate(_handoff_ref())
        self.assertEqual(receipt.status, PROMOTION_READY)
        self.assertEqual(receipt.candidate_id, "candidate-123")

    # ---- 事实 2：缺 handoff -> BLOCK ----
    def test_02_missing_handoff_blocks(self) -> None:
        receipt = self.validator.validate(None)
        self.assertEqual(receipt.status, "BLOCK")

    # ---- 事实 3：状态错误 -> BLOCK ----
    def test_03_wrong_status_blocks(self) -> None:
        receipt = self.validator.validate(_handoff_ref(handoff_status="FAILED"))
        self.assertEqual(receipt.status, "BLOCK")

    # ---- 事实 4：candidate_id 缺失 -> BLOCK ----
    def test_04_missing_candidate_id_blocks(self) -> None:
        receipt = self.validator.validate(_handoff_ref(candidate_id=""))
        self.assertEqual(receipt.status, "BLOCK")

    # ---- 事实 5：frozen immutable ----
    def test_05_receipt_immutable(self) -> None:
        receipt = self.validator.validate(_handoff_ref())
        with self.assertRaises(AttributeError):
            receipt.status = "BLOCK"  # type: ignore[misc]

    # ---- 事实 6：Controller 无 readiness 依赖 ----
    def test_06_controller_no_readiness_import(self) -> None:
        import axiom.brain.canary_controller as c
        leaked = {"canary_promotion_readiness", "PromotionReadinessValidator",
                  "PromotionReadinessReceipt", "PromotionReadinessRequest"}
        self.assertTrue(leaked.isdisjoint(set(vars(c).keys())),
                        f"controller has readiness import: {leaked & set(vars(c).keys())}")

    def test_07_controller_delegates(self) -> None:
        controller = CanaryController()
        controller._runtime_boundary = CanaryRuntimeBoundary(
            promotion_readiness_validator=PromotionReadinessValidator(),
        )
        receipt = controller.prepare_promotion_readiness(_handoff_ref())
        self.assertEqual(receipt.status, PROMOTION_READY)

    # ---- 事实 7：RuntimeBoundary 单向依赖 ----
    def test_08_runtime_boundary_one_way_dependency(self) -> None:
        import axiom.brain.canary_runtime_boundary as rb
        import axiom.brain.canary_controller as c
        self.assertIn("PromotionReadinessValidator", set(vars(rb).keys()),
                      "runtime boundary must import the readiness validator (one-way)")
        self.assertNotIn("canary_promotion_readiness", set(vars(c).keys()),
                      "controller must NOT import the readiness module")

    def test_09_runtime_boundary_delegates(self) -> None:
        boundary = CanaryRuntimeBoundary(promotion_readiness_validator=PromotionReadinessValidator())
        receipt = boundary.prepare_promotion_readiness(_handoff_ref())
        self.assertEqual(receipt.status, PROMOTION_READY)

    def test_10_runtime_boundary_no_validator_blocks(self) -> None:
        boundary = CanaryRuntimeBoundary()
        receipt = boundary.prepare_promotion_readiness(_handoff_ref())
        self.assertEqual(receipt.status, "BLOCK")

    # ---- 事实 8：无 PromotionGate import ----
    def test_11_no_promotion_gate_import(self) -> None:
        import axiom.brain.canary_promotion_readiness as m
        leaked = {"PromotionGate", "promote", "canary_promotion_gate"}
        self.assertTrue(leaked.isdisjoint(set(vars(m).keys())),
                        f"readiness imports PromotionGate: {leaked & set(vars(m).keys())}")

    # ---- 事实 9：无 IndependentVerifier import ----
    def test_12_no_independent_verifier_import(self) -> None:
        import axiom.brain.canary_promotion_readiness as m
        leaked = {"IndependentVerifier", "verify", "canary_verification"}
        self.assertTrue(leaked.isdisjoint(set(vars(m).keys())),
                        f"readiness imports IndependentVerifier: {leaked & set(vars(m).keys())}")

    # ---- 事实 10：无 findings.models import ----
    def test_13_no_findings_models_import(self) -> None:
        import axiom.brain.canary_promotion_readiness as m
        leaked = {"findings", "canary_finding", "Finding", "FindingStore", "findings.models"}
        self.assertTrue(leaked.isdisjoint(set(vars(m).keys())),
                        f"readiness imports findings: {leaked & set(vars(m).keys())}")

    # ---- 事实 11：无 EvidenceBinding import ----
    def test_14_no_evidence_binding_import(self) -> None:
        import axiom.brain.canary_promotion_readiness as m
        leaked = {"EvidenceBinding", "canary_evidence_binding", "EvidenceBindingStore"}
        self.assertTrue(leaked.isdisjoint(set(vars(m).keys())),
                        f"readiness imports EvidenceBinding: {leaked & set(vars(m).keys())}")

    # ---- 事实 12：无 Finding 创建 ----
    def test_15_no_finding_creation(self) -> None:
        import axiom.brain.canary_promotion_readiness as m
        code_only = _strip_docstrings(inspect.getsource(m))
        self.assertNotIn("Finding(", code_only, "readiness creates Finding()")
        self.assertNotIn("persist(", code_only, "readiness calls persist()")

    # ---- 事实 13：无 bounty ----
    def test_16_no_bounty_submission(self) -> None:
        import axiom.brain.canary_promotion_readiness as m
        forbidden = {"requests", "httpx", "socket", "urllib", "submit_bounty"}
        leaked = forbidden & set(vars(m).keys())
        self.assertTrue(not leaked, f"readiness has bounty submission: {leaked}")
        code_only = _strip_docstrings(inspect.getsource(m))
        self.assertNotIn("submit_bounty(", code_only, "readiness calls external bounty submission")

    # ---- 事实 14：无 network ----
    def test_17_no_network_imports(self) -> None:
        import axiom.brain.canary_promotion_readiness as m
        forbidden = {"requests", "httpx", "socket", "urllib"}
        self.assertTrue(forbidden.isdisjoint(set(vars(m).keys())),
                        f"readiness network leaked: {forbidden & set(vars(m).keys())}")

    # ---- 事实 15：无 filesystem ----
    def test_18_no_filesystem_access(self) -> None:
        import axiom.brain.canary_promotion_readiness as m
        for mod in ("os", "json", "Path"):
            self.assertNotIn(mod, set(vars(m).keys()),
                             f"readiness imports {mod} (filesystem access)")
        code_only = _strip_docstrings(inspect.getsource(m))
        self.assertNotIn("open(", code_only, "readiness reads a file")
        self.assertNotIn("authorized_canary.json", code_only,
                         "readiness references configs/local/authorized_canary.json in code")


if __name__ == "__main__":
    unittest.main()
