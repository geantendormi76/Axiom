# -*- coding: utf-8 -*-
"""
Existing Promotion Pipeline Adapter 契约（Phase 8-A / AT156-165 延伸）。

建立 PromotionReadinessReceipt → Existing Promotion Pipeline 的最小连接层：
PromotionReadinessReceipt → PromotionPipelineAdapter → PromotionPipelineResult。

本阶段只建立连接契约，不调用 PromotionGate.promote()，不调用 IndependentVerifier.verify()。

严格限制：
  - 不修改 gates/*。
  - 不修改 IndependentVerifier。
  - 不修改 findings/models.py。
  - 不创建 Finding。
  - 不调用 bounty API。
  - 不触碰真实 Canary。
  - 不触网。

依赖方向（单向，禁止 Controller 直接 import adapter 模块）：
    Controller -> RuntimeBoundary -> PromotionPipelineAdapter

事实 1（missing receipt → BLOCK）：adapter.evaluate(None) → BLOCK。
事实 2（wrong status → BLOCK）：adapter.evaluate(非 READY_FOR_PROMOTION_PIPELINE receipt) → BLOCK。
事实 3（missing PromotionGate → PIPELINE_UNAVAILABLE）：adapter.evaluate(valid receipt, gate=None) → PIPELINE_UNAVAILABLE。
事实 4（missing IndependentVerifier → PIPELINE_UNAVAILABLE）：adapter.evaluate(valid receipt, verifier=None) → PIPELINE_UNAVAILABLE。
事实 5（valid dependency → PIPELINE_READY）：adapter.evaluate(valid receipt, gate+verifier present) → PIPELINE_READY。
事实 6（frozen immutable）：PromotionPipelineResult 为 frozen dataclass，赋值抛 AttributeError。
事实 7（Controller no direct import）：Controller 不 import canary_promotion_pipeline_adapter 模块。
事实 8（RuntimeBoundary single direction）：RuntimeBoundary import adapter；Controller 不 import。
事实 9（no Finding creation）：adapter 模块不 create Finding()。
事实 10（no bounty）：adapter 模块不引用外部 bounty 平台。
事实 11（no network）：adapter 模块命名空间干净（无 requests/httpx/socket/urllib）。
事实 12（no filesystem）：adapter 模块不 import os/json/Path；不读文件。

禁止：调用 PromotionGate.promote()；调用 IndependentVerifier.verify()；创建 Finding()；
修改 gates/* / verifier/* / findings/models.py；调用 bounty API；触碰真实 Canary；触网。

RED 证明（实现前运行）：
    ModuleNotFoundError: No module named 'axiom.brain.canary_promotion_pipeline_adapter'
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


from axiom.brain.canary_promotion_pipeline_adapter import (  # noqa: E402
    PIPELINE_READY,
    PromotionPipelineAdapter,
    PromotionPipelineResult,
)
from axiom.brain.canary_promotion_readiness import (  # noqa: E402
    PROMOTION_READY,
    PromotionReadinessReceipt,
)
from axiom.brain.canary_runtime_boundary import CanaryRuntimeBoundary  # noqa: E402
from axiom.brain.canary_controller import CanaryController  # noqa: E402


# ---------------------------------------------------------------------------
# Fixtures（占位引用，非真实对象；duck typing 依赖）
# ---------------------------------------------------------------------------
class _FakeGate:
    """占位 PromotionGate 引用（duck typing，非真实 PromotionGate）。"""


class _FakeVerifier:
    """占位 IndependentVerifier 引用（duck typing，非真实 IndependentVerifier）。"""


def _receipt(**kw) -> PromotionReadinessReceipt:
    base = dict(
        candidate_id="candidate-123",
        status=PROMOTION_READY,
        reason="",
    )
    base.update(kw)
    return PromotionReadinessReceipt(**base)


class PromotionPipelineAdapterContractTests(unittest.TestCase):
    """Existing Promotion Pipeline Adapter 契约。"""

    def setUp(self) -> None:
        self.gate = _FakeGate()
        self.verifier = _FakeVerifier()

    # ---- 事实 5：valid dependency → PIPELINE_READY ----
    def test_01_valid_dependencies_ready(self) -> None:
        adapter = PromotionPipelineAdapter(promotion_gate=self.gate, independent_verifier=self.verifier)
        result = adapter.evaluate(_receipt())
        self.assertEqual(result.pipeline_status, PIPELINE_READY)
        self.assertEqual(result.candidate_id, "candidate-123")

    # ---- 事实 1：missing receipt → BLOCK ----
    def test_02_missing_receipt_blocks(self) -> None:
        adapter = PromotionPipelineAdapter(promotion_gate=self.gate, independent_verifier=self.verifier)
        result = adapter.evaluate(None)
        self.assertEqual(result.pipeline_status, "BLOCK")

    # ---- 事实 2：wrong status → BLOCK ----
    def test_03_wrong_status_blocks(self) -> None:
        adapter = PromotionPipelineAdapter(promotion_gate=self.gate, independent_verifier=self.verifier)
        result = adapter.evaluate(_receipt(status="FAILED"))
        self.assertEqual(result.pipeline_status, "BLOCK")

    # ---- 事实 3：missing PromotionGate → PIPELINE_UNAVAILABLE ----
    def test_04_missing_promotion_gate_unavailable(self) -> None:
        adapter = PromotionPipelineAdapter(promotion_gate=None, independent_verifier=self.verifier)
        result = adapter.evaluate(_receipt())
        self.assertEqual(result.pipeline_status, "PIPELINE_UNAVAILABLE")

    # ---- 事实 4：missing IndependentVerifier → PIPELINE_UNAVAILABLE ----
    def test_05_missing_independent_verifier_unavailable(self) -> None:
        adapter = PromotionPipelineAdapter(promotion_gate=self.gate, independent_verifier=None)
        result = adapter.evaluate(_receipt())
        self.assertEqual(result.pipeline_status, "PIPELINE_UNAVAILABLE")

    # ---- 事实 6：frozen immutable ----
    def test_06_result_immutable(self) -> None:
        adapter = PromotionPipelineAdapter(promotion_gate=self.gate, independent_verifier=self.verifier)
        result = adapter.evaluate(_receipt())
        with self.assertRaises(AttributeError):
            result.pipeline_status = "BLOCK"  # type: ignore[misc]

    # ---- 事实 7：Controller no direct import ----
    def test_07_controller_no_direct_import(self) -> None:
        import axiom.brain.canary_controller as c
        leaked = {"canary_promotion_pipeline_adapter", "PromotionPipelineAdapter",
                  "PromotionPipelineResult", "PromotionPipelineRequest"}
        self.assertTrue(leaked.isdisjoint(set(vars(c).keys())),
                        f"controller has pipeline adapter import: {leaked & set(vars(c).keys())}")

    def test_08_controller_delegates(self) -> None:
        controller = CanaryController()
        controller._runtime_boundary = CanaryRuntimeBoundary(
            promotion_pipeline_adapter=PromotionPipelineAdapter(
                promotion_gate=self.gate, independent_verifier=self.verifier,
            ),
        )
        result = controller.prepare_promotion_pipeline(_receipt())
        self.assertEqual(result.pipeline_status, PIPELINE_READY)

    # ---- 事实 8：RuntimeBoundary single direction ----
    def test_09_runtime_boundary_one_way_dependency(self) -> None:
        import axiom.brain.canary_runtime_boundary as rb
        import axiom.brain.canary_controller as c
        self.assertIn("PromotionPipelineAdapter", set(vars(rb).keys()),
                      "runtime boundary must import the pipeline adapter (one-way)")
        self.assertNotIn("canary_promotion_pipeline_adapter", set(vars(c).keys()),
                      "controller must NOT import the pipeline adapter module")

    def test_10_runtime_boundary_delegates(self) -> None:
        boundary = CanaryRuntimeBoundary(promotion_pipeline_adapter=PromotionPipelineAdapter(
            promotion_gate=self.gate, independent_verifier=self.verifier,
        ))
        result = boundary.prepare_promotion_pipeline(_receipt())
        self.assertEqual(result.pipeline_status, PIPELINE_READY)

    def test_11_runtime_boundary_no_adapter_blocks(self) -> None:
        boundary = CanaryRuntimeBoundary()
        result = boundary.prepare_promotion_pipeline(_receipt())
        self.assertEqual(result.pipeline_status, "BLOCK")

    # ---- 事实 9：no Finding creation ----
    def test_12_no_finding_creation(self) -> None:
        import axiom.brain.canary_promotion_pipeline_adapter as m
        code_only = _strip_docstrings(inspect.getsource(m))
        self.assertNotIn("Finding(", code_only, "adapter creates Finding()")
        self.assertNotIn("persist(", code_only, "adapter calls persist()")

    # ---- 事实 10：no bounty ----
    def test_13_no_bounty_submission(self) -> None:
        import axiom.brain.canary_promotion_pipeline_adapter as m
        forbidden = {"requests", "httpx", "socket", "urllib", "submit_bounty"}
        leaked = forbidden & set(vars(m).keys())
        self.assertTrue(not leaked, f"adapter has bounty submission: {leaked}")
        code_only = _strip_docstrings(inspect.getsource(m))
        self.assertNotIn("submit_bounty(", code_only, "adapter calls external bounty submission")

    # ---- 事实 11：no network ----
    def test_14_no_network_imports(self) -> None:
        import axiom.brain.canary_promotion_pipeline_adapter as m
        forbidden = {"requests", "httpx", "socket", "urllib"}
        self.assertTrue(forbidden.isdisjoint(set(vars(m).keys())),
                        f"adapter network leaked: {forbidden & set(vars(m).keys())}")

    # ---- 事实 12：no filesystem ----
    def test_15_no_filesystem_access(self) -> None:
        import axiom.brain.canary_promotion_pipeline_adapter as m
        for mod in ("os", "json", "Path"):
            self.assertNotIn(mod, set(vars(m).keys()),
                             f"adapter imports {mod} (filesystem access)")
        code_only = _strip_docstrings(inspect.getsource(m))
        self.assertNotIn("open(", code_only, "adapter reads a file")
        self.assertNotIn("authorized_canary.json", code_only,
                         "adapter references configs/local/authorized_canary.json in code")

    # ---- 附加：不既接 PromotionGate / IndependentVerifier 原语、不调用 promote()/verify() ----
    def test_16_no_promotion_gate_or_verifier_import(self) -> None:
        import axiom.brain.canary_promotion_pipeline_adapter as m
        leaked = {"PromotionGate", "IndependentVerifier", "findings", "canary_finding",
                  "FindingStore", "findings.models", "EvidenceBinding", "canary_evidence_binding"}
        self.assertTrue(leaked.isdisjoint(set(vars(m).keys())),
                        f"adapter imports forbidden originals: {leaked & set(vars(m).keys())}")
        code_only = _strip_docstrings(inspect.getsource(m))
        self.assertNotIn(".promote(", code_only, "adapter calls PromotionGate.promote()")
        self.assertNotIn(".verify(", code_only, "adapter calls IndependentVerifier.verify()")


if __name__ == "__main__":
    unittest.main()
