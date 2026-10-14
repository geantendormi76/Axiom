# -*- coding: utf-8 -*-
"""
Canary Fresh Confirmation Integration 契约（Task 28 = Fresh Independent Verification Confirmation Contract）。

复用已有 CanaryRuntimeEvidence（Phase 11-J）与 FreshVerificationResult（verifier/fresh_verifier.py）：
CanaryRuntimeEvidence + FreshVerificationResult -> FreshEvidenceConfirmation -> CanaryVerificationReceipt
(11-L) -> CanarySubmissionPreparationBoundary.prepare_submission (11-M 硬门控)。

本阶段定位：Fresh Confirmation Contract（把独立双盲纯净隔离复验连接到运行时证据，仅生成
FreshEvidenceConfirmation；并在 11-M 执行硬门控）。
本阶段不是：进入真实验证 / 新建 Verifier / VerificationEngine / TruthEngine / 写入 EvidenceStore /
生成 Finding / 提交 bounty / 进入 Bounty Submission / PromotionGate。

架构意图：复用 frozen dataclass / Fail-Closed / duck typing 模式；不新建验证引擎；不重新设计。

原则：
  - 复用 boundary 模式（frozen dataclass / Fail-Closed / duck typing）；
  - 不新建 Verifier / VerificationEngine / TruthEngine / 真实验证器；
  - 不重新授权：证据已在上游生成（Phase 11-J）；本阶段不重新授权、不新增 authorization 字段。

禁止：新建 Verifier / VerificationEngine / TruthEngine / 进入真实验证；新建 Finding /
新建 FindingStore / 写入 EvidenceStore / 绕过 FreshEvidenceConfirmationBoundary / 进入
Bounty Submission / PromotionGate.promote() / BountySubmissionPackage / live target / 真实运行时执行。

禁止：requests/httpx/socket/urllib / filesystem / Finding() / FindingStore / submit_bounty /
PromotionGate / IndependentVerifier / authorized_canary.json。

依赖方向（单向）：
    FreshEvidenceConfirmationBoundary -> (CanaryRuntimeEvidence, FreshVerificationResult)
    CanarySubmissionPreparationBoundary -> (FreshEvidenceConfirmation via CanaryVerificationReceipt)

READY 契约（FreshEvidenceConfirmation，必须同时满足，默认 BLOCK）：
  事实 1：valid evidence + fresh corroborates → FRESH_CONFIRMATION_READY。
  事实 2：fresh missing → BLOCK。
  事实 3：fresh not reproduced → BLOCK。
  事实 4：fresh invariant not vulnerable → BLOCK。
  事实 5：CanaryEvidence non-READY → BLOCK。
  事实 6：target/scope 缺失（空）→ BLOCK（无法建立目标身份匹配）。
  事实 7：agreement = confirmed 且 target/scope 与 CanaryRuntimeEvidence 精确匹配。
  事实 8：frozen immutable。
  事实 9：无外部验证引擎（只建确认契约，不进入真实验证）。
  事实 10：无 network。
  事实 11：无 filesystem。
  事实 12：无 Finding / EvidenceStore。

11-M 硬门控契约（CanarySubmissionPreparationBoundary.prepare_submission）：
  事实 13：receipt 有效 + fresh_confirmation 缺失 → BLOCK（默认 Fail-Closed，旧调用方不得放行）。
  事实 14：receipt 有效 + fresh_confirmation 非 READY → BLOCK。
  事实 15：receipt 有效 + fresh_confirmation 合法 READY + 合法 receipt → Boundary-generated READY。
  事实 16：RuntimeBoundary / Controller 委托链（fresh 凭证透传）。
"""

import os
import re
import sys
import inspect
import unittest
from dataclasses import dataclass
from typing import Any

_CORE_SRC = os.path.join(
    os.path.dirname(os.path.abspath(__file__)), "..", "..", "packages", "core", "src",
)
if _CORE_SRC not in sys.path:
    sys.path.insert(0, _CORE_SRC)


def _strip_docstrings(source: str) -> str:
    """移除所有 triple-quote 字符串（docstring），仅保留代码文本避免 docstring 假阳性。"""
    return re.sub(r'""".*?"""', '', source, flags=re.S)


from axiom.brain.canary_fresh_confirmation_integration import (  # noqa: E402
    FRESH_CONFIRMATION_READY,
    FRESH_CONFIRMATION_BLOCKED,
    FreshEvidenceConfirmation,
    FreshEvidenceConfirmationBoundary,
    FreshEvidenceConfirmationAdapter,
)
from axiom.brain.canary_runtime_evidence_integration import (  # noqa: E402
    RUNTIME_EVIDENCE_READY,
)
from axiom.brain.canary_submission_preparation_integration import (  # noqa: E402
    SUBMISSION_PREPARATION_READY_STATUS,
    SUBMISSION_PREPARATION_BLOCKED,
    CanarySubmissionPreparationIntegrationAdapter,
    CanarySubmissionPreparationRequest,
)
from axiom.brain.canary_verification_receipt_integration import (  # noqa: E402
    VERIFICATION_RECEIPT_READY,
    CanaryVerificationReceipt,
)
from axiom.brain.canary_runtime_boundary import CanaryRuntimeBoundary  # noqa: E402
from axiom.brain.canary_controller import CanaryController  # noqa: E402


# ---------------------------------------------------------------------------
# Fixtures（轻量 fake，匹配真实字段名，供 duck typing 边界读取）
# ---------------------------------------------------------------------------
@dataclass(frozen=True)
class _FakeInvariant:
    invariant_type: str = "canary"
    status: str = "vulnerable"  # confirmed | vulnerable | inconclusive
    rationale: str = ""
    sufficiency: str = ""


@dataclass(frozen=True)
class _FakeFreshResult:
    is_reproduced: bool = True
    status_code: int = 200
    raw_bytes: bytes = b""
    content_hash: str = "sha256:deadbeef"
    invariant_evaluation: Any = None
    latency_ms: int = 10
    verifier_id: str = "fresh-verifier-0001"
    reproduced_curl: str = "curl https://example.com/poc"
    sandbox_id: str = "fresh-sandbox-0001"
    principal_id: str = "principal-0001"
    session_fingerprint: str = "fp"
    credential_epoch: int = 1
    error_message: str = ""

    def __post_init__(self) -> None:
        if self.invariant_evaluation is None:
            object.__setattr__(self, "invariant_evaluation", _FakeInvariant())


@dataclass(frozen=True)
class _FakeEvidence:
    evidence_status: str = RUNTIME_EVIDENCE_READY
    target_identity: str = "https://example.com"
    scope: str = "https://example.com/*"
    receipt_id: str = "canary-runtime-evidence-receipt-0001"
    reason: str = ""


def _evidence(evidence_status: str = RUNTIME_EVIDENCE_READY,
              target_identity: str = "https://example.com",
              scope: str = "https://example.com/*") -> Any:
    return _FakeEvidence(evidence_status=evidence_status,
                         target_identity=target_identity,
                         scope=scope)


def _fresh(is_reproduced: bool = True,
           invariant_status: str = "vulnerable",
           content_hash: str = "sha256:deadbeef") -> Any:
    inv = _FakeInvariant(status=invariant_status)
    return _FakeFreshResult(is_reproduced=is_reproduced,
                            invariant_evaluation=inv,
                            content_hash=content_hash)


def _fresh_confirmation(confirmation_status: str = FRESH_CONFIRMATION_READY) -> Any:
    """Task 28：构造一个有效（或指定状态）的 FreshEvidenceConfirmation。"""
    return FreshEvidenceConfirmation(
        evidence_id="canary-verification-receipt-evidence-0001",
        target_identity="https://example.com",
        scope="https://example.com/*",
        confirmation_status=confirmation_status,
        agreement="confirmed",
        reason="fresh independent double-blind reproduction corroborates canary evidence",
    )


_UNSET = object()


def _receipt(fresh_confirmation: Any = _UNSET) -> Any:
    """Task 28：默认携带有效独立双盲复验凭证的合法 Receipt。

    用哨兵区分「未传（缺省有效凭证）」与「显式 None（缺失凭证）」。
    """
    if fresh_confirmation is _UNSET:
        fresh_confirmation = _fresh_confirmation()
    return CanaryVerificationReceipt(
        evidence_id="canary-verification-receipt-evidence-0001",
        target_identity="https://example.com",
        scope="https://example.com/*",
        receipt_status=VERIFICATION_RECEIPT_READY,
        reason="canary verification receipt prepared",
        fresh_confirmation=fresh_confirmation,
    )


def _prep_request(receipt: Any) -> Any:
    return CanarySubmissionPreparationRequest(verification_receipt=receipt)


# ---------------------------------------------------------------------------
# FreshEvidenceConfirmationBoundary 契约
# ---------------------------------------------------------------------------
class FreshEvidenceConfirmationBoundaryContractTests(unittest.TestCase):
    """FreshEvidenceConfirmationBoundary 契约（默认 BLOCK，Fail-Closed）。"""

    def setUp(self) -> None:
        self.boundary = FreshEvidenceConfirmationBoundary()

    # ---- 事实 1：valid evidence + fresh corroborates → FRESH_CONFIRMATION_READY ----
    def test_01_valid_allows_ready(self) -> None:
        evidence = _evidence()
        result = self.boundary.confirm(evidence, _fresh())
        self.assertEqual(result.confirmation_status, FRESH_CONFIRMATION_READY)
        self.assertEqual(result.agreement, "confirmed")
        self.assertEqual(result.target_identity, evidence.target_identity)  # 精确匹配
        self.assertEqual(result.scope, evidence.scope)  # 精确匹配

    # ---- 事实 2：fresh missing → BLOCK ----
    def test_02_missing_fresh_blocks(self) -> None:
        result = self.boundary.confirm(_evidence(), None)
        self.assertEqual(result.confirmation_status, FRESH_CONFIRMATION_BLOCKED)

    # ---- 事实 3：fresh not reproduced → BLOCK ----
    def test_03_not_reproduced_blocks(self) -> None:
        result = self.boundary.confirm(_evidence(), _fresh(is_reproduced=False))
        self.assertEqual(result.confirmation_status, FRESH_CONFIRMATION_BLOCKED)

    # ---- 事实 4：fresh invariant not vulnerable → BLOCK ----
    def test_04_invariant_not_vulnerable_blocks(self) -> None:
        result = self.boundary.confirm(_evidence(), _fresh(invariant_status="confirmed"))
        self.assertEqual(result.confirmation_status, FRESH_CONFIRMATION_BLOCKED)

    # ---- 事实 5：CanaryEvidence non-READY → BLOCK ----
    def test_05_evidence_not_ready_blocks(self) -> None:
        result = self.boundary.confirm(_evidence(evidence_status="BLOCK"), _fresh())
        self.assertEqual(result.confirmation_status, FRESH_CONFIRMATION_BLOCKED)

    # ---- 事实 6：target/scope 缺失（空）→ BLOCK（无法建立目标身份匹配）----
    def test_06_missing_target_or_scope_blocks(self) -> None:
        result = self.boundary.confirm(
            _evidence(target_identity="", scope=""), _fresh()
        )
        self.assertEqual(result.confirmation_status, FRESH_CONFIRMATION_BLOCKED)
        # 补充：content_hash 空 → BLOCK。
        result = self.boundary.confirm(_evidence(), _fresh(content_hash=""))
        self.assertEqual(result.confirmation_status, FRESH_CONFIRMATION_BLOCKED)

    # ---- 事实 7：agreement = confirmed 且 target/scope 精确匹配 CanaryRuntimeEvidence ----
    def test_07_agreement_and_target_scope_match(self) -> None:
        evidence = _evidence(target_identity="https://target-a", scope="https://target-a/v1/*")
        result = self.boundary.confirm(evidence, _fresh())
        self.assertEqual(result.agreement, "confirmed")
        self.assertEqual(result.target_identity, "https://target-a")
        self.assertEqual(result.scope, "https://target-a/v1/*")

    # ---- 事实 8：frozen immutable ----
    def test_08_frozen_immutable(self) -> None:
        result = self.boundary.confirm(_evidence(), _fresh())
        with self.assertRaises(AttributeError):
            result.confirmation_status = "BLOCK"  # type: ignore[misc]

    # ---- 事实 9：无外部验证引擎（只建确认契约，不进入真实验证）----
    def test_09_no_verification_engine(self) -> None:
        import axiom.brain.canary_fresh_confirmation_integration as m
        code_only = _strip_docstrings(inspect.getsource(m))
        confirm_calls = re.findall(r"\w+\.confirm\(", code_only)
        self.assertEqual(
            confirm_calls,
            ["_fresh_evidence_confirmation_capability_boundary.confirm("],
            "module calls an external verification engine",
        )
        self.assertNotIn("verifier", set(vars(m).keys()), "module imports verifier")
        self.assertNotIn("verification_engine", set(vars(m).keys()), "module imports verification engine")

    # ---- 事实 10：无 network ----
    def test_10_no_network(self) -> None:
        import axiom.brain.canary_fresh_confirmation_integration as m
        forbidden = {"requests", "httpx", "socket", "urllib"}
        self.assertTrue(forbidden.isdisjoint(set(vars(m).keys())),
                        f"module network leaked: {forbidden & set(vars(m).keys())}")

    # ---- 事实 11：无 filesystem ----
    def test_11_no_filesystem(self) -> None:
        import axiom.brain.canary_fresh_confirmation_integration as m
        for mod in ("os", "json", "Path"):
            self.assertNotIn(mod, set(vars(m).keys()), f"module imports {mod} (filesystem)")
        code_only = _strip_docstrings(inspect.getsource(m))
        self.assertNotIn("open(", code_only, "module reads a file")

    # ---- 事实 12：不创建 Finding / 不访问 EvidenceStore ----
    def test_12_no_finding_or_evidence_store(self) -> None:
        import axiom.brain.canary_fresh_confirmation_integration as m
        code_only = _strip_docstrings(inspect.getsource(m))
        self.assertNotIn("Finding(", code_only, "module creates Finding() directly")
        self.assertNotIn("FindingStore", code_only, "module references FindingStore")
        self.assertNotIn("EvidenceStore", code_only, "module references EvidenceStore")


# ---------------------------------------------------------------------------
# 11-M 硬门控契约
# ---------------------------------------------------------------------------
class FreshConfirmationGateContractTests(unittest.TestCase):
    """11-M CanarySubmissionPreparationBoundary 对独立双盲复验凭证的硬门控。"""

    def setUp(self) -> None:
        self.adapter = CanarySubmissionPreparationIntegrationAdapter()

    # ---- 事实 13：receipt 有效 + fresh_confirmation 缺失 → BLOCK（默认 Fail-Closed）----
    def test_13_missing_confirmation_blocks(self) -> None:
        receipt = _receipt(fresh_confirmation=None)
        result = self.adapter.prepare_submission(_prep_request(receipt))
        self.assertEqual(result.preparation_status, SUBMISSION_PREPARATION_BLOCKED)

    # ---- 事实 14：receipt 有效 + fresh_confirmation 非 READY → BLOCK ----
    def test_14_non_ready_confirmation_blocks(self) -> None:
        receipt = _receipt(fresh_confirmation=_fresh_confirmation(confirmation_status="BLOCK"))
        result = self.adapter.prepare_submission(_prep_request(receipt))
        self.assertEqual(result.preparation_status, SUBMISSION_PREPARATION_BLOCKED)

    # ---- 事实 15：receipt 有效 + fresh_confirmation 合法 READY + 合法 receipt → READY ----
    def test_15_legit_ready_allows(self) -> None:
        receipt = _receipt(fresh_confirmation=_fresh_confirmation(
            confirmation_status=FRESH_CONFIRMATION_READY))
        result = self.adapter.prepare_submission(_prep_request(receipt))
        self.assertEqual(result.preparation_status, SUBMISSION_PREPARATION_READY_STATUS)

    # ---- 事实 16：RuntimeBoundary / Controller 委托链（fresh 凭证透传）----
    def test_16_runtime_boundary_and_controller_delegation(self) -> None:
        # RuntimeBoundary 未接线 → BLOCK。
        boundary = CanaryRuntimeBoundary()
        result = boundary.prepare_canary_submission_preparation(_prep_request(_receipt()))
        self.assertEqual(result.preparation_status, SUBMISSION_PREPARATION_BLOCKED)
        # RuntimeBoundary 接线（fresh 凭证有效）→ READY。
        boundary = CanaryRuntimeBoundary(
            canary_submission_preparation_integration_adapter=CanarySubmissionPreparationIntegrationAdapter()
        )
        result = boundary.prepare_canary_submission_preparation(_prep_request(_receipt()))
        self.assertEqual(result.preparation_status, SUBMISSION_PREPARATION_READY_STATUS)
        # Controller 全链委托 → READY。
        controller = CanaryController(
            runtime_boundary=CanaryRuntimeBoundary(
                canary_submission_preparation_integration_adapter=CanarySubmissionPreparationIntegrationAdapter()
            )
        )
        result = controller.prepare_canary_submission_preparation(_prep_request(_receipt()))
        self.assertEqual(result.preparation_status, SUBMISSION_PREPARATION_READY_STATUS)


if __name__ == "__main__":
    unittest.main()
