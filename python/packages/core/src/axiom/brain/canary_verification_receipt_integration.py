# -*- coding: utf-8 -*-
"""
Canary Verification Receipt Integration 模块（Phase 11-L = Canary Verification Receipt Integration Contract）。

复用已有 CanaryEvidenceVerificationResult（Phase 11-K）与 receipt boundary 模式：
CanaryEvidenceVerificationResult -> CanaryVerificationReceiptRequest -> CanaryVerificationReceipt。

本阶段定位：Verification Receipt Contract（把验证结果转换为验证回执契约，仅生成 CanaryVerificationReceipt）。
本阶段不是：调用 IndependentVerifier.verify() / 新增 Verifier / VerificationEngine / TruthEngine /
创建 Finding / 写入 FindingStore / 提交 bounty / 进入真实验证。

架构意图：把 CanaryEvidenceVerificationResult 连接到 VerificationReceipt（IntegrationAdapter ->
Existing Capability Boundary）。复用 Evidence/receipt boundary 模式（frozen dataclass / Fail-Closed /
duck typing）；不新建 Verifier / VerificationEngine / TruthEngine；不重新设计。

原则：
  - 复用 Evidence boundary 模式（frozen dataclass / Fail-Closed / duck typing）；
    不新建 Verifier / VerificationEngine / TruthEngine / 真实验证器。
  - 不复制 Phase 11-K CanaryEvidenceVerificationBoundary 的 Fail-Closed 判定；
    通过 duck typing 复用 CanaryVerificationReceiptBoundary.create_receipt（不新建 receipt 引擎）。
  - 不重新授权：验证已在上游完成（Phase 11-K）；本阶段不重新授权、不新增 authorization 字段、
    不复制 scope/identity 校验。

禁止：调用 IndependentVerifier.verify()；新增 Verifier / VerificationEngine / TruthEngine / 进入真实验证；
新建 Finding / 新建 FindingStore / 写入 EvidenceStore / 绕过 CanaryVerificationReceiptBoundary / 进入
Bounty Submission / PromotionGate.promote() / IndependentVerifier.verify() /
BountySubmissionPackage / live target / 真实运行时执行。

禁止：requests/httpx/socket/urllib / filesystem / Finding() / FindingStore / submit_bounty /
PromotionGate / IndependentVerifier / authorized_canary.json。

依赖方向（单向）：
    CanaryVerificationReceiptIntegrationAdapter -> CanaryVerificationReceiptBoundary
"""

from dataclasses import dataclass
from typing import Any, Optional

from axiom.brain.canary_evidence_verification_integration import (  # noqa: F401
    EVIDENCE_VERIFICATION_READY,
    CanaryEvidenceVerificationResult,
)

# 验证回执就绪状态常量。
VERIFICATION_RECEIPT_READY = "VERIFICATION_RECEIPT_READY"
VERIFICATION_RECEIPT_READY_STATUS = VERIFICATION_RECEIPT_READY

# 未就绪 / 失败状态。
VERIFICATION_RECEIPT_BLOCKED = "BLOCK"

# Fail-Closed 原因。
_MISSING_REQUEST_REASON = "missing canary verification receipt request"
_MISSING_RESULT_REASON = "missing canary evidence verification result"
_NOT_READY_REASON = "canary evidence verification result not ready"
_UNAVAILABLE_REASON = "canary verification receipt capability unavailable"

# 哨兵：区分「无参构造（缺省复用 CanaryVerificationReceiptBoundary）」与「显式 None（禁用 → BLOCK）」。
_UNSET = object()


# ---------------------------------------------------------------------------
# 不可变数据合同
# ---------------------------------------------------------------------------
@dataclass(frozen=True)
class CanaryVerificationReceiptRequest:
    """Canary 验证回执请求合同：携带上游验证结果（Phase 11-K 产物）。"""

    verification_result: Any


@dataclass(frozen=True)
class CanaryVerificationReceipt:
    """Canary 验证回执合同（frozen，禁止外部修改）。

    receipt_status ∈ {"BLOCK", "VERIFICATION_RECEIPT_READY"}。
    """

    evidence_id: str
    target_identity: str
    scope: str
    receipt_status: str = ""  # "BLOCK" | "VERIFICATION_RECEIPT_READY"
    reason: str = ""


# ---------------------------------------------------------------------------
# Verification receipt capability（只建 CanaryVerificationReceipt 回执契约，不进入真实验证）
# ---------------------------------------------------------------------------
class CanaryVerificationReceiptBoundary:
    """CanaryEvidenceVerificationResult -> CanaryVerificationReceipt 转换（只建回执契约，不进入真实验证）。

    __slots__ = ()：capability 为无状态转换，禁止实例化后新增属性。
    只读 pulling result 字段；不修改 source；不生成 Finding；不提交 bounty。
    """

    __slots__ = ()

    def create_receipt(self, result: Any) -> CanaryVerificationReceipt:
        """将 CanaryEvidenceVerificationResult 装配为 CanaryVerificationReceipt（Fail-Closed）。

        - result is None → BLOCK。
        - result.verification_status != EVIDENCE_VERIFICATION_READY → BLOCK。
        ALLOW：valid result → VERIFICATION_RECEIPT_READY（只建回执契约，不进入真实验证、
              不生成 Finding、不提交 bounty、不触网、不读 filesystem）。
        """
        # A. result missing → BLOCK。
        if result is None:
            return self._block(_MISSING_RESULT_REASON)
        # B. verification status not ready → BLOCK。
        if getattr(result, "verification_status", "") != EVIDENCE_VERIFICATION_READY:
            return self._block(f"{_NOT_READY_REASON}: {getattr(result, 'verification_status', '')}")
        # C. ALLOW：只建回执契约（透传 result 字段，不修改、不进入真实验证、
        #    不生成 Finding、不提交 bounty）。
        return CanaryVerificationReceipt(
            evidence_id=str(getattr(result, "evidence_id", "")),
            target_identity=str(getattr(result, "target_identity", "")),
            scope=str(getattr(result, "scope", "")),
            receipt_status=VERIFICATION_RECEIPT_READY,
            reason="canary verification receipt prepared for existing authorized verification",
        )

    @staticmethod
    def _block(reason: str) -> CanaryVerificationReceipt:
        """Fail-Closed：构造一个 BLOCK 验证回执合同。"""
        return CanaryVerificationReceipt(
            evidence_id="",
            target_identity="",
            scope="",
            receipt_status=VERIFICATION_RECEIPT_BLOCKED,
            reason=reason,
        )


# ---------------------------------------------------------------------------
# CanaryVerificationReceiptIntegrationAdapter
# ---------------------------------------------------------------------------
class CanaryVerificationReceiptIntegrationAdapter:
    """
    CanaryEvidenceVerificationResult -> CanaryVerificationReceipt 集成边界。

    复用 CanaryVerificationReceiptBoundary.create_receipt（duck typing）：
      - request is None → BLOCK
      - verification_result missing → BLOCK
      - result.verification_status not ready → BLOCK
      - receipt capability (boundary) is None → BLOCK
      - 其余 → VERIFICATION_RECEIPT_READY（复用 CanaryVerificationReceiptBoundary.create_receipt，
            只建回执契约，不进入真实验证 / 不生成 Finding / 不提交 bounty）
    """

    __slots__ = ("_canary_verification_receipt_capability_boundary",)

    def __init__(self, canary_verification_receipt_capability_boundary=_UNSET):
        # 缺省复用已有 CanaryVerificationReceiptBoundary（Phase 11-L）：无参构造即具备回执集成能力；
        # 显式 None 才禁用（Fail-Closed BLOCK，见 test_05）。
        if canary_verification_receipt_capability_boundary is _UNSET:
            self._canary_verification_receipt_capability_boundary = CanaryVerificationReceiptBoundary()
        else:
            self._canary_verification_receipt_capability_boundary = (
                canary_verification_receipt_capability_boundary
            )

    def create_receipt(self, request: Any) -> CanaryVerificationReceipt:
        """CanaryVerificationReceiptRequest -> CanaryVerificationReceipt（Fail-Closed，复用边界）。

        - request is None → BLOCK。
        - verification_result missing → BLOCK。
        - result.verification_status not ready → BLOCK。
        - receipt capability unavailable → BLOCK。
        ALLOW：valid result → 复用已有 CanaryVerificationReceiptBoundary.create_receipt()，
              映射 CanaryVerificationReceipt.receipt_status → VERIFICATION_RECEIPT_READY。
        """
        # A. request missing → BLOCK。
        if request is None:
            return self._block(_MISSING_REQUEST_REASON)
        # B. verification result missing → BLOCK。
        verification_result = getattr(request, "verification_result", None)
        if verification_result is None:
            return self._block(_MISSING_RESULT_REASON)
        # C. verification status not ready → BLOCK。
        if getattr(verification_result, "verification_status", "") != EVIDENCE_VERIFICATION_READY:
            return self._block(f"{_NOT_READY_REASON}: {getattr(verification_result, 'verification_status', '')}")
        # D. receipt capability unavailable → BLOCK。
        if self._canary_verification_receipt_capability_boundary is None:
            return self._block(_UNAVAILABLE_REASON)
        # E. ALLOW：复用 CanaryVerificationReceiptBoundary.create_receipt（只建回执契约，
        #    不进入真实验证 / 不生成 Finding / 不提交 bounty）。
        receipt = (
            self._canary_verification_receipt_capability_boundary.create_receipt(verification_result)
        )
        if getattr(receipt, "receipt_status", "") != VERIFICATION_RECEIPT_READY:
            return self._block(getattr(receipt, "reason", _UNAVAILABLE_REASON))
        return receipt

    @staticmethod
    def _block(reason: str) -> CanaryVerificationReceipt:
        """Fail-Closed：构造一个 BLOCK 验证回执合同结果。"""
        return CanaryVerificationReceipt(
            evidence_id="",
            target_identity="",
            scope="",
            receipt_status=VERIFICATION_RECEIPT_BLOCKED,
            reason=reason,
        )
