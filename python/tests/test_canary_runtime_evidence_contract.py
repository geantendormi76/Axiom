# -*- coding: utf-8 -*-
"""
Canary Runtime Result Capture 契约（Phase 9-F = Canary Runtime Result Capture Contract）。

CanaryRuntimeExecutionResult -> CanaryRuntimeEvidenceCaptureBoundary.capture -> CanaryRuntimeEvidenceRecord。

本阶段只建立 Evidence Capture Contract：只生成 CanaryRuntimeEvidenceRecord，不访问真实目标。

禁止：真实目标访问 / requests-httpx / socket / filesystem / Finding() / FindingStore /
EvidenceStore.write() / bounty submit / Real Canary。

依赖方向（单向，禁止 Controller 直接 import canary_runtime_evidence）：
    Controller -> RuntimeBoundary -> CanaryRuntimeEvidenceCaptureBoundary

事实 1（valid runtime_execution_result + evidence_reference → EVIDENCE_CAPTURE_READY）：capture(valid request) → EVIDENCE_CAPTURE_READY。
事实 2（request is None → BLOCK）：capture(None) → BLOCK。
事实 3（runtime_execution_result is None → BLOCK）：capture(runtime_execution_result=None request) → BLOCK。
事实 4（runtime_status != RUNTIME_EXECUTION_READY → BLOCK）：capture(无效 status runtime result) → BLOCK。
事实 5（evidence_reference missing → BLOCK）：capture(evidence_reference="" request) → BLOCK。
事实 6（frozen immutable）：CanaryRuntimeEvidenceRecord 为 frozen dataclass，赋值抛 AttributeError。
事实 7（Controller 不直接 import canary_runtime_evidence）：Controller 不 import canary_runtime_evidence。
事实 8（RuntimeBoundary 单向依赖）：RuntimeBoundary import canary_runtime_evidence；Controller 不 import。
事实 9（RuntimeBoundary 委托）：RuntimeBoundary.prepare_canary_runtime_evidence 委托 capture。
事实 10（adapter 未接线 → BLOCK）：RuntimeBoundary 未配 adapter → BLOCK。
事实 11（无 network）：本模块不 import requests/httpx/socket/urllib。
事实 12（无 filesystem）：本模块不 import os/json/Path；源码无 open(。
事实 13（不创建 Finding）：本模块不 import findings；源码无 Finding(。
事实 14（不提交 bounty）：本模块不引用 submit_bounty / bounty API。
事实 15（不调用 PromotionGate）：本模块不 import PromotionGate；源码无 .promote(。
事实 16（不调用 IndependentVerifier）：本模块不 import IndependentVerifier；源码无 .verify(。

RED 证明（实现前运行）：
    ModuleNotFoundError: No module named 'axiom.brain.canary_runtime_evidence'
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


from axiom.brain.canary_runtime_evidence import (  # noqa: E402
    EVIDENCE_CAPTURE_READY,
    EVIDENCE_CAPTURE_BLOCKED,
    CanaryRuntimeEvidenceCaptureBoundary,
    CanaryRuntimeEvidenceRecord,
)
from axiom.brain.canary_runtime_execution import (  # noqa: E402
    RUNTIME_EXECUTION_READY,
    CanaryRuntimeExecutionResult,
)
from axiom.brain.canary_runtime_boundary import CanaryRuntimeBoundary  # noqa: E402
from axiom.brain.canary_controller import CanaryController  # noqa: E402


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------
def _runtime_result(**kw) -> CanaryRuntimeExecutionResult:
    base = dict(
        execution_status=RUNTIME_EXECUTION_READY,
        target_identity="ikuai8.com",
        scope="all",
        runtime_reference="rt-123",
        reason="",
    )
    base.update(kw)
    return CanaryRuntimeExecutionResult(**base)


def _request(runtime_execution_result: Any, evidence_reference: str = "ev-123") -> Any:
    from axiom.brain.canary_runtime_evidence import CanaryRuntimeEvidenceRequest
    return CanaryRuntimeEvidenceRequest(
        runtime_execution_result=runtime_execution_result,
        captured_at="2099-01-01T00:00:00Z",
        evidence_reference=evidence_reference,
    )


class CanaryRuntimeEvidenceCaptureBoundaryContractTests(unittest.TestCase):
    """Canary Runtime Result Capture 契约。"""

    boundary = CanaryRuntimeEvidenceCaptureBoundary()

    # ---- 事实 1：valid runtime_execution_result + evidence_reference → EVIDENCE_CAPTURE_READY ----
    def test_01_valid_allows_ready(self) -> None:
        result = self.boundary.capture(_request(_runtime_result()))
        self.assertEqual(result.capture_status, EVIDENCE_CAPTURE_READY)
        self.assertEqual(result.target_identity, "ikuai8.com")
        self.assertEqual(result.scope, "all")
        self.assertIsNotNone(result.evidence_reference)

    # ---- 事实 2：request is None → BLOCK ----
    def test_02_missing_request_blocks(self) -> None:
        result = self.boundary.capture(None)
        self.assertEqual(result.capture_status, EVIDENCE_CAPTURE_BLOCKED)

    # ---- 事实 3：runtime_execution_result is None → BLOCK ----
    def test_03_missing_runtime_result_blocks(self) -> None:
        result = self.boundary.capture(_request(runtime_execution_result=None))
        self.assertEqual(result.capture_status, EVIDENCE_CAPTURE_BLOCKED)

    # ---- 事实 4：runtime_status != RUNTIME_EXECUTION_READY → BLOCK ----
    def test_04_wrong_runtime_status_blocks(self) -> None:
        result = self.boundary.capture(_request(_runtime_result(execution_status="BLOCK")))
        self.assertEqual(result.capture_status, EVIDENCE_CAPTURE_BLOCKED)

    # ---- 事实 5：evidence_reference missing → BLOCK ----
    def test_05_missing_evidence_reference_blocks(self) -> None:
        result = self.boundary.capture(_request(_runtime_result(), evidence_reference=""))
        self.assertEqual(result.capture_status, EVIDENCE_CAPTURE_BLOCKED)

    # ---- 事实 6：frozen immutable ----
    def test_06_frozen_immutable(self) -> None:
        result = self.boundary.capture(_request(_runtime_result()))
        with self.assertRaises(AttributeError):
            result.capture_status = "BLOCK"  # type: ignore[misc]

    # ---- 事实 7：Controller 不直接 import canary_runtime_evidence ----
    def test_07_controller_no_direct_import(self) -> None:
        import axiom.brain.canary_controller as c
        leaked = {"canary_runtime_evidence", "CanaryRuntimeEvidenceCaptureBoundary",
                  "CanaryRuntimeEvidenceRecord", "CanaryRuntimeEvidenceRequest"}
        self.assertTrue(leaked.isdisjoint(set(vars(c).keys())),
                        f"controller has canary_runtime_evidence import: {leaked & set(vars(c).keys())}")

    # ---- 事实 8：RuntimeBoundary 单向依赖 ----
    def test_08_runtime_boundary_one_way_dependency(self) -> None:
        import axiom.brain.canary_runtime_boundary as rb
        import axiom.brain.canary_controller as c
        self.assertIn("CanaryRuntimeEvidenceCaptureBoundary", set(vars(rb).keys()),
                      "runtime boundary must import canary_runtime_evidence (one-way)")
        self.assertNotIn("canary_runtime_evidence", set(vars(c).keys()),
                      "controller must NOT import canary_runtime_evidence")

    # ---- 事实 9：RuntimeBoundary 委托 ----
    def test_09_runtime_boundary_delegates(self) -> None:
        boundary = CanaryRuntimeBoundary(canary_runtime_evidence_boundary=CanaryRuntimeEvidenceCaptureBoundary())
        result = boundary.prepare_canary_runtime_evidence(_request(_runtime_result()))
        self.assertEqual(result.capture_status, EVIDENCE_CAPTURE_READY)

    # ---- 事实 10：adapter 未接线 → BLOCK ----
    def test_10_runtime_boundary_unwired_blocks(self) -> None:
        boundary = CanaryRuntimeBoundary()
        result = boundary.prepare_canary_runtime_evidence(_request(_runtime_result()))
        self.assertEqual(result.capture_status, EVIDENCE_CAPTURE_BLOCKED)

    # ---- 事实 11：无 network ----
    def test_11_no_network(self) -> None:
        import axiom.brain.canary_runtime_evidence as m
        forbidden = {"requests", "httpx", "socket", "urllib"}
        self.assertTrue(forbidden.isdisjoint(set(vars(m).keys())),
                        f"module network leaked: {forbidden & set(vars(m).keys())}")

    # ---- 事实 12：无 filesystem ----
    def test_12_no_filesystem(self) -> None:
        import axiom.brain.canary_runtime_evidence as m
        for mod in ("os", "json", "Path"):
            self.assertNotIn(mod, set(vars(m).keys()), f"module imports {mod} (filesystem)")
        code_only = _strip_docstrings(inspect.getsource(m))
        self.assertNotIn("open(", code_only, "module reads a file")
        self.assertNotIn("authorized_canary.json", code_only,
                         "module references configs/local/authorized_canary.json in code")

    # ---- 事实 13：不创建 Finding ----
    def test_13_no_finding(self) -> None:
        import axiom.brain.canary_runtime_evidence as m
        self.assertNotIn("findings", set(vars(m).keys()), "module imports findings")
        code_only = _strip_docstrings(inspect.getsource(m))
        self.assertNotIn("Finding(", code_only, "module creates Finding() directly")
        self.assertNotIn("FindingStore", code_only, "module references FindingStore")

    # ---- 事实 14：不提交 bounty ----
    def test_14_no_bounty(self) -> None:
        import axiom.brain.canary_runtime_evidence as m
        forbidden = {"requests", "httpx", "socket", "urllib", "submit_bounty", "os", "json", "Path"}
        self.assertTrue(forbidden.isdisjoint(set(vars(m).keys())),
                        f"module bounty/fs leaked: {forbidden & set(vars(m).keys())}")
        code_only = _strip_docstrings(inspect.getsource(m))
        self.assertNotIn("submit_bounty(", code_only, "module calls external bounty submission")

    # ---- 事实 15：不调用 PromotionGate ----
    def test_15_no_promotion_gate(self) -> None:
        import axiom.brain.canary_runtime_evidence as m
        self.assertNotIn("PromotionGate", set(vars(m).keys()), "module imports PromotionGate")
        code_only = _strip_docstrings(inspect.getsource(m))
        self.assertNotIn(".promote(", code_only, "module calls PromotionGate.promote()")

    # ---- 事实 16：不调用 IndependentVerifier ----
    def test_16_no_independent_verifier(self) -> None:
        import axiom.brain.canary_runtime_evidence as m
        self.assertNotIn("IndependentVerifier", set(vars(m).keys()), "module imports IndependentVerifier")
        code_only = _strip_docstrings(inspect.getsource(m))
        self.assertNotIn(".verify(", code_only, "module calls IndependentVerifier.verify()")


if __name__ == "__main__":
    unittest.main()
