# -*- coding: utf-8 -*-
"""
Canary Verified Receipt Assembly 契约（Task 28 = Fresh Independent Verification Confirmation）。

目标只有一句：
    在 11-K → 11-L 的交界处，将 FreshEvidenceConfirmation 注入 CanaryVerificationReceiptRequest，
    恢复 Task 28 的生产可达 READY 路径。

新增：receipt assembly helper / factory `build_verified_receipt`（位于
canary_verification_receipt_integration.py，靠近 11-K result + fresh confirmation → 11-L receipt
的边界，而非 controller）。

本函数不是「大 orchestrator」：
  - 不调 prepare_canary_evidence_verification()（不承接 11-K）。
  - 不调 FreshVerifier.verify()（不重拥有 fresh 流水线）。
  - 只「组合」已有结果：11-K result + 11-J evidence + Task 28 fresh_result → CanaryVerificationReceipt。

允许：新增 receipt assembly helper/factory + contract test。
不修改：fresh_verifier.py / canary_fresh_confirmation_integration.py /
canary_submission_preparation_integration.py / canary_runtime_boundary.py / canary_controller.py。

依赖方向（单向）：
    build_verified_receipt -> (FreshEvidenceConfirmationAdapter, CanaryVerificationReceiptIntegrationAdapter)

RED 证明（实现前运行）：
    AttributeError: module 'axiom.brain.canary_verification_receipt_integration'
    has no attribute 'build_verified_receipt'
"""

import os
import re
import sys
import inspect
import unittest
import types
from typing import Any

_CORE_SRC = os.path.join(
    os.path.dirname(os.path.abspath(__file__)), "..", "..", "packages", "core", "src",
)
if _CORE_SRC not in sys.path:
    sys.path.insert(0, _CORE_SRC)


def _strip_docstrings(source: str) -> str:
    """移除所有 triple-quote 字符串（docstring），仅保留代码文本避免 docstring 假阳性。"""
    return re.sub(r'""".*?"""', '', source, flags=re.S)


from axiom.brain.canary_verification_receipt_integration import (  # noqa: E402
    VERIFICATION_RECEIPT_READY_STATUS,
    VERIFICATION_RECEIPT_BLOCKED,
    build_verified_receipt,
)
from axiom.brain import canary_submission_preparation_integration as _ssp  # noqa: E402
from axiom.brain.canary_evidence_verification_integration import (  # noqa: E402
    CanaryEvidenceVerificationResult,
    EVIDENCE_VERIFICATION_READY,
)
from axiom.brain.canary_runtime_evidence_integration import (  # noqa: E402
    CanaryRuntimeEvidence,
    RUNTIME_EVIDENCE_READY,
)
from axiom.brain.canary_fresh_confirmation_integration import (  # noqa: E402
    FRESH_CONFIRMATION_READY_STATUS,
    FRESH_CONFIRMATION_BLOCKED,
)

_SUBMISSION_READY = _ssp.SUBMISSION_PREPARATION_READY_STATUS
_NOT_FRESH_READY_REASON = _ssp._NOT_FRESH_READY_REASON


# ---------------------------------------------------------------------------
# Fixtures（三个输入，均构造为 READY）
# ---------------------------------------------------------------------------
def _result(verification_status: str = EVIDENCE_VERIFICATION_READY) -> Any:
    return CanaryEvidenceVerificationResult(
        evidence_id="canary-evidence-verification-evidence-0001",
        target_identity="https://example.com",
        scope="https://example.com/*",
        verification_status=verification_status,
        reason="canary evidence verification prepared",
    )


def _evidence(evidence_status: str = RUNTIME_EVIDENCE_READY) -> Any:
    return CanaryRuntimeEvidence(
        receipt_id="canary-runtime-evidence-receipt-0001",
        runtime_reference="canary-runtime-execution-reference-0001",
        target_identity="https://example.com",
        scope="https://example.com/*",
        evidence_status=evidence_status,
        reason="canary runtime evidence prepared",
    )


def _fresh_result(
    is_reproduced: bool = True,
    invariant_status: str = "vulnerable",
    content_hash: str = "sha256:reproduced-poc",
) -> Any:
    """最小 duck-typed FreshVerificationResult（仅含 FreshEvidenceConfirmationBoundary 读取的字段）。"""
    return types.SimpleNamespace(
        is_reproduced=is_reproduced,
        status_code=200,
        raw_bytes=b"",
        content_hash=content_hash,
        invariant_evaluation=types.SimpleNamespace(status=invariant_status),
        latency_ms=1.0,
        verifier_id="fresh-verifier-prime",
        reproduced_curl="curl https://example.com",
        sandbox_id="fresh-sandbox-001",
    )


class VerifiedReceiptAssemblyContractTests(unittest.TestCase):
    """Task 28：build_verified_receipt closure contract（11-K + 11-J + Task 28 → 11-L）。"""

    # ---- 事实 1（closure）：三输入 READY → receipt READY 且 fresh_confirmation READY ----
    def test_01_assembly_allows_ready(self) -> None:
        receipt = build_verified_receipt(_result(), _evidence(), _fresh_result())
        self.assertEqual(receipt.receipt_status, VERIFICATION_RECEIPT_READY_STATUS)
        self.assertIsNotNone(receipt.evidence_id)
        # 关键：FreshEvidenceConfirmation 已注入 receipt，且为 READY。
        self.assertIsNotNone(receipt.fresh_confirmation)
        self.assertEqual(
            getattr(receipt.fresh_confirmation, "confirmation_status", ""),
            FRESH_CONFIRMATION_READY_STATUS,
        )

    # ---- 事实 2（端到端）：prepare_submission 不再因 _MISSING_FRESH_REASON BLOCK ----
    def test_02_submission_reaches_ready(self) -> None:
        receipt = build_verified_receipt(_result(), _evidence(), _fresh_result())
        result = _ssp.CanarySubmissionPreparationIntegrationAdapter().prepare_submission(
            _ssp.CanarySubmissionPreparationRequest(verification_receipt=receipt)
        )
        self.assertEqual(result.preparation_status, _SUBMISSION_READY)
        self.assertNotIn(_NOT_FRESH_READY_REASON, result.reason or "")

    # ---- 事实 3（Fail-Closed）：fresh 未复现 → receipt.fresh_confirmation BLOCK ----
    def test_03_fresh_not_reproduced_blocks_confirmation(self) -> None:
        receipt = build_verified_receipt(_result(), _evidence(), _fresh_result(is_reproduced=False))
        self.assertEqual(receipt.receipt_status, VERIFICATION_RECEIPT_READY_STATUS)
        self.assertEqual(
            getattr(receipt.fresh_confirmation, "confirmation_status", ""),
            FRESH_CONFIRMATION_BLOCKED,
        )

    # ---- 事实 4（Fail-Closed）：fresh 未就绪 → prepare_submission 因 _NOT_FRESH_READY BLOCK ----
    def test_04_fresh_not_ready_blocks_submission(self) -> None:
        receipt = build_verified_receipt(_result(), _evidence(), _fresh_result(is_reproduced=False))
        request = _ssp.CanarySubmissionPreparationRequest(verification_receipt=receipt)
        result = _ssp.CanarySubmissionPreparationIntegrationAdapter().prepare_submission(request)
        self.assertEqual(result.preparation_status, _ssp.SUBMISSION_PREPARATION_BLOCKED)
        self.assertIn(_NOT_FRESH_READY_REASON, result.reason or "")

    # ---- 事实 5（Fail-Closed）：11-K result 未就绪 → receipt BLOCK ----
    def test_05_verification_result_not_ready_blocks_receipt(self) -> None:
        receipt = build_verified_receipt(
            _result(verification_status="BLOCK"), _evidence(), _fresh_result()
        )
        self.assertEqual(receipt.receipt_status, VERIFICATION_RECEIPT_BLOCKED)

    # ---- 事实 6：receipt frozen immutable ----
    def test_06_frozen_immutable(self) -> None:
        receipt = build_verified_receipt(_result(), _evidence(), _fresh_result())
        with self.assertRaises(AttributeError):
            receipt.receipt_status = "BLOCK"  # type: ignore[misc]

    # ---- 事实 7：build_verified_receipt 是函数（非 class / 非方法）----
    def test_07_is_function(self) -> None:
        self.assertTrue(inspect.isfunction(build_verified_receipt))

    # ---- 事实 8：不承接 11-K（不调 prepare_canary_evidence_verification）----
    def test_08_does_not_own_eleven_k(self) -> None:
        import axiom.brain.canary_verification_receipt_integration as m
        code_only = _strip_docstrings(inspect.getsource(m))
        self.assertNotIn("prepare_canary_evidence_verification", code_only)
        self.assertNotIn(".verify(", code_only, "assembly must not call verify()")

    # ---- 事实 9：无 verification / receipt 引擎（仅复用既有 adapter/boundary）----
    def test_09_no_engine(self) -> None:
        import axiom.brain.canary_verification_receipt_integration as m
        self.assertNotIn("verifier", set(vars(m).keys()))
        self.assertNotIn("engine", set(vars(m).keys()))

    # ---- 事实 10：无 network ----
    def test_10_no_network(self) -> None:
        import axiom.brain.canary_verification_receipt_integration as m
        forbidden = {"requests", "httpx", "socket", "urllib"}
        self.assertTrue(forbidden.isdisjoint(set(vars(m).keys())))

    # ---- 事实 11：无 filesystem ----
    def test_11_no_filesystem(self) -> None:
        import axiom.brain.canary_verification_receipt_integration as m
        for mod in ("os", "json", "Path"):
            self.assertNotIn(mod, set(vars(m).keys()))
        code_only = _strip_docstrings(inspect.getsource(m))
        self.assertNotIn("open(", code_only)


if __name__ == "__main__":
    unittest.main()
