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
from axiom.brain.canary_fresh_confirmation_integration import (  # noqa: F401
    FreshEvidenceConfirmationAdapter,
    FreshEvidenceConfirmationRequest,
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
    """Canary 验证回执请求合同：携带上游验证结果（Phase 11-K 产物）与独立双盲复验凭证（Task 28）。

    fresh_confirmation 为合法输入路径：由上游 FreshEvidenceConfirmationAdapter 生成的
    FreshEvidenceConfirmation 经本请求透传至 CanaryVerificationReceiptBoundary.create_receipt()，
    由其 stamped 到真实 Receipt；禁止在调用方手动重建 Receipt。
    """

    verification_result: Any
    fresh_confirmation: Any = None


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
    # Task 28：独立双盲纯净隔离复验凭证（FreshEvidenceConfirmation），由 create_receipt() 透传。
    fresh_confirmation: Any = None


# ---------------------------------------------------------------------------
# Verification receipt capability（只建 CanaryVerificationReceipt 回执契约，不进入真实验证）
# ---------------------------------------------------------------------------
class CanaryVerificationReceiptBoundary:
    """CanaryEvidenceVerificationResult -> CanaryVerificationReceipt 转换（只建回执契约，不进入真实验证）。

    __slots__ = ()：capability 为无状态转换，禁止实例化后新增属性。
    只读 pulling result 字段；不修改 source；不生成 Finding；不提交 bounty。
    """

    __slots__ = ()

    def create_receipt(self, result: Any, fresh_confirmation: Any = None) -> CanaryVerificationReceipt:
        """将 CanaryEvidenceVerificationResult 装配为 CanaryVerificationReceipt（Fail-Closed）。

        - result is None → BLOCK。
        - result.verification_status != EVIDENCE_VERIFICATION_READY → BLOCK。
        fresh_confirmation 经合法输入路径透传（Task 28）：由上游 FreshEvidenceConfirmationAdapter
        生成 FreshEvidenceConfirmation，经 CanaryVerificationReceiptRequest 传入，此处 stamped 到
        真实 Receipt；禁止在调用方手动重建 Receipt、禁止伪造任何 READY 状态。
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
            fresh_confirmation=fresh_confirmation,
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
        # Task 28：经合法输入路径透传 fresh_confirmation 至边界。
        fresh_confirmation = getattr(request, "fresh_confirmation", None)
        receipt = (
            self._canary_verification_receipt_capability_boundary.create_receipt(
                verification_result, fresh_confirmation
            )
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


# ---------------------------------------------------------------------------
# 11-K → 11-L 汇合：Verified Receipt Assembly（Task 28 最小修复）
# ---------------------------------------------------------------------------
def build_verified_receipt(
    verification_result: Any,
    evidence: Any,
    fresh_result: Any,
) -> CanaryVerificationReceipt:
    """在 11-K → 11-L 交界处把已有结果装配为可提交证据（注入 FreshEvidenceConfirmation）。

    职责边界：只「组合」已有结果为可提交证据；不生成验证结果、不调 verify()、不重拥有流水线。

    三个输入（当前不在同一方法中可见，本函数是唯一汇合点）：
      - verification_result：Phase 11-K CanaryEvidenceVerificationResult（验证产物）。
      - evidence：Phase 11-J CanaryRuntimeEvidence（运行时证据）。
      - fresh_result：Task 28 FreshVerificationResult（独立双盲纯净隔离复验产物）。

    内部经合法输入路径（不新建引擎、不复制 Fail-Closed 判定）：
      1. FreshEvidenceConfirmationAdapter().confirm(
           FreshEvidenceConfirmationRequest(evidence, fresh_result)) → FreshEvidenceConfirmation
      2. CanaryVerificationReceiptRequest(verification_result, fresh_confirmation)
      3. CanaryVerificationReceiptIntegrationAdapter().create_receipt(request) → CanaryVerificationReceipt

    Fail-Closed：任一输入未就绪 → receipt_status=VERIFICATION_RECEIPT_BLOCKED；
    fresh 未就绪 → receipt.fresh_confirmation.confirmation_status=BLOCK，
    下游 prepare_submission 因 _NOT_FRESH_READY_REASON（非 _MISSING_FRESH_REASON）BLOCK。

    不修改：fresh_verifier / canary_fresh_confirmation_integration / canary_submission_*
    / canary_runtime_boundary / canary_controller / 11-K verify() 调用方。
    """
    # 1. 经合法输入路径把 CanaryRuntimeEvidence + FreshVerificationResult 装配为
    #    FreshEvidenceConfirmation（复用既有 FreshEvidenceConfirmationAdapter，不新建）。
    fresh_confirmation = FreshEvidenceConfirmationAdapter().confirm(
        FreshEvidenceConfirmationRequest(evidence=evidence, fresh_result=fresh_result)
    )
    # 2. 汇合 11-K 产物 + Task 28 fresh 确认凭证为一个 receipt 请求。
    request = CanaryVerificationReceiptRequest(
        verification_result=verification_result,
        fresh_confirmation=fresh_confirmation,
    )
    # 3. 复用既有 CanaryVerificationReceiptIntegrationAdapter（duck typing）建回执契约，
    #    fresh_confirmation 经合法输入路径透传至 CanaryVerificationReceipt.fresh_confirmation。
    return CanaryVerificationReceiptIntegrationAdapter().create_receipt(request)
