# -*- coding: utf-8 -*-
"""
Canary Submission Preparation Integration 模块（Phase 11-M = Canary Submission Preparation Integration Contract）。

复用已有 CanaryVerificationReceipt（Phase 11-L）与 submission preparation boundary 模式：
CanaryVerificationReceipt -> CanarySubmissionPreparationRequest -> CanarySubmissionPreparationResult。

本阶段定位：Submission Preparation Contract（把验证回执转换为提交准备契约，仅生成
CanarySubmissionPreparationResult）。
本阶段不是：进入真实 bounty submission / 调用 submit_bounty() / 创建 BountySubmissionPackage /
新增 Submission Engine / 创建 Finding / 写入 FindingStore / 进入真实验证。

架构意图：把 CanaryVerificationReceipt 连接到 SubmissionPreparationResult（IntegrationAdapter ->
Existing Capability Boundary）。复用 submission boundary 模式（frozen dataclass / Fail-Closed /
duck typing）；不新建 Submission Engine；不重新设计。

原则：
  - 复用 submission boundary 模式（frozen dataclass / Fail-Closed / duck typing）；
    不新建 Submission Engine / 真实提交器。
  - 不复制 Phase 11-L CanaryVerificationReceiptBoundary 的 Fail-Closed 判定；
    通过 duck typing 复用 CanarySubmissionPreparationBoundary.prepare_submission（不新建 submission 引擎）。
  - 不重新授权：回执已在上游生成（Phase 11-L）；本阶段不重新授权、不新增 authorization 字段、
    不复制 scope/identity 校验。

禁止：进入真实 bounty submission / 调用 submit_bounty() / 创建 BountySubmissionPackage /
新增 Submission Engine / 调用 IndependentVerifier.verify() / 新增 Verifier / VerificationEngine /
TruthEngine / 创建 Finding / 写入 FindingStore / 绕过 CanarySubmissionPreparationBoundary / 进入
Bounty Submission / PromotionGate.promote() / BountySubmissionPackage / live target / 真实运行时执行。

禁止：requests/httpx/socket/urllib / filesystem / Finding() / FindingStore / submit_bounty /
PromotionGate / IndependentVerifier / BountySubmissionPackage / authorized_canary.json。

依赖方向（单向）：
    CanarySubmissionPreparationIntegrationAdapter -> CanarySubmissionPreparationBoundary
"""

from dataclasses import dataclass
from typing import Any, Optional

from axiom.brain.canary_verification_receipt_integration import (  # noqa: F401
    VERIFICATION_RECEIPT_READY,
    CanaryVerificationReceipt,
)
from axiom.brain.canary_fresh_confirmation_integration import (  # noqa: F401
    FRESH_CONFIRMATION_READY,
)

# 提交准备就绪状态常量。
SUBMISSION_PREPARATION_READY = "SUBMISSION_PREPARATION_READY"
SUBMISSION_PREPARATION_READY_STATUS = SUBMISSION_PREPARATION_READY

# 未就绪 / 失败状态。
SUBMISSION_PREPARATION_BLOCKED = "BLOCK"

# Fail-Closed 原因。
_MISSING_REQUEST_REASON = "missing canary submission preparation request"
_MISSING_RECEIPT_REASON = "missing canary verification receipt"
_NOT_READY_REASON = "canary verification receipt not ready"
_MISSING_FRESH_REASON = "missing fresh independent verification confirmation"
_NOT_FRESH_READY_REASON = "fresh independent verification confirmation not ready"
_UNAVAILABLE_REASON = "canary submission preparation capability unavailable"

# 哨兵：区分「无参构造（缺省复用 CanarySubmissionPreparationBoundary）」与「显式 None（禁用 → BLOCK）」。
_UNSET = object()


# ---------------------------------------------------------------------------
# 不可变数据合同
# ---------------------------------------------------------------------------
@dataclass(frozen=True)
class CanarySubmissionPreparationRequest:
    """Canary 提交准备请求合同：携带上游验证回执（Phase 11-L 产物）与真实 Finding。

    finding：同一已确证 Finding 的真实 FindingRecord（Gap 1：真实 PoC/trace/evidence_refs
    向赏金报告传播所必需）。缺省 None 时保持既有占位装配行为（向后兼容）。
    """

    verification_receipt: Any
    finding: Any = None


@dataclass(frozen=True)
class CanarySubmissionPreparationResult:
    """Canary 提交准备结果合同（frozen，禁止外部修改）。

    preparation_status ∈ {"BLOCK", "SUBMISSION_PREPARATION_READY"}。
    """

    evidence_id: str
    target_identity: str
    scope: str
    preparation_status: str = ""  # "BLOCK" | "SUBMISSION_PREPARATION_READY"
    reason: str = ""
    finding: Any = None  # Gap 1：真实 FindingRecord（供 Package Boundary 复用 compose_from_finding）


# ---------------------------------------------------------------------------
# Submission preparation capability（只建 CanarySubmissionPreparationResult 准备契约，不进入真实 submission）
# ---------------------------------------------------------------------------
class CanarySubmissionPreparationBoundary:
    """CanaryVerificationReceipt -> CanarySubmissionPreparationResult 转换（只建准备契约，不进入真实 submission）。

    __slots__ = ()：capability 为无状态转换，禁止实例化后新增属性。
    只读 pulling receipt 字段；不修改 source；不生成 Finding；不提交 bounty。
    """

    __slots__ = ()

    def prepare_submission(self, receipt: Any, finding: Any = None) -> CanarySubmissionPreparationResult:
        """将 CanaryVerificationReceipt 装配为 CanarySubmissionPreparationResult（Fail-Closed）。

        finding：真实 FindingRecord（Gap 1）。仅透传，不修改、不重新生成；Package Boundary
        据此决定是否复用 BountySubmissionPackage.compose_from_finding。缺省 None 时保持既有
        占位装配行为（向后兼容）。

        - receipt is None → BLOCK。
        - receipt.receipt_status != VERIFICATION_RECEIPT_READY → BLOCK。
        ALLOW：valid receipt → SUBMISSION_PREPARATION_READY（只建准备契约，不进入真实 submission、
              不生成 Finding、不提交 bounty、不触网、不读 filesystem）。
        """
        # A. receipt missing → BLOCK。
        if receipt is None:
            return self._block(_MISSING_RECEIPT_REASON)
        # B. receipt status not ready → BLOCK。
        if getattr(receipt, "receipt_status", "") != VERIFICATION_RECEIPT_READY:
            return self._block(f"{_NOT_READY_REASON}: {getattr(receipt, 'receipt_status', '')}")
        # B1. Task 28 硬门控：独立双盲复验凭证缺失 → BLOCK（默认 Fail-Closed，
        #     旧调用方缺少该凭证时不得因向后兼容而放行）。
        fresh_confirmation = getattr(receipt, "fresh_confirmation", None)
        if fresh_confirmation is None:
            return self._block(_MISSING_FRESH_REASON)
        # B2. Task 28 硬门控：独立双盲复验凭证未就绪 → BLOCK。
        if getattr(fresh_confirmation, "confirmation_status", "") != FRESH_CONFIRMATION_READY:
            return self._block(f"{_NOT_FRESH_READY_REASON}: {getattr(fresh_confirmation, 'confirmation_status', '')}")
        # C. ALLOW：只建准备契约（透传 receipt 字段与真实 finding，不修改、不进入真实
        #    submission、不生成 Finding、不提交 bounty）。
        return CanarySubmissionPreparationResult(
            evidence_id=str(getattr(receipt, "evidence_id", "")),
            target_identity=str(getattr(receipt, "target_identity", "")),
            scope=str(getattr(receipt, "scope", "")),
            preparation_status=SUBMISSION_PREPARATION_READY,
            reason="canary submission preparation prepared for existing authorized receipt",
            finding=finding,
        )

    @staticmethod
    def _block(reason: str) -> CanarySubmissionPreparationResult:
        """Fail-Closed：构造一个 BLOCK 提交准备结果合同。"""
        return CanarySubmissionPreparationResult(
            evidence_id="",
            target_identity="",
            scope="",
            preparation_status=SUBMISSION_PREPARATION_BLOCKED,
            reason=reason,
        )


# ---------------------------------------------------------------------------
# CanarySubmissionPreparationIntegrationAdapter
# ---------------------------------------------------------------------------
class CanarySubmissionPreparationIntegrationAdapter:
    """
    CanaryVerificationReceipt -> CanarySubmissionPreparationResult 集成边界。

    复用 CanarySubmissionPreparationBoundary.prepare_submission（duck typing）：
      - request is None → BLOCK
      - verification_receipt missing → BLOCK
      - receipt.receipt_status not ready → BLOCK
      - preparation capability (boundary) is None → BLOCK
      - 其余 → SUBMISSION_PREPARATION_READY（复用 CanarySubmissionPreparationBoundary.prepare_submission，
            只建准备契约，不进入真实 submission / 不生成 Finding / 不提交 bounty）
    """

    __slots__ = ("_canary_submission_preparation_capability_boundary",)

    def __init__(self, canary_submission_preparation_capability_boundary=_UNSET):
        # 缺省复用已有 CanarySubmissionPreparationBoundary（Phase 11-M）：无参构造即具备提交准备集成能力；
        # 显式 None 才禁用（Fail-Closed BLOCK，见 test_05）。
        if canary_submission_preparation_capability_boundary is _UNSET:
            self._canary_submission_preparation_capability_boundary = CanarySubmissionPreparationBoundary()
        else:
            self._canary_submission_preparation_capability_boundary = (
                canary_submission_preparation_capability_boundary
            )

    def prepare_submission(self, request: Any) -> CanarySubmissionPreparationResult:
        """CanarySubmissionPreparationRequest -> CanarySubmissionPreparationResult（Fail-Closed，复用边界）。

        - request is None → BLOCK。
        - verification_receipt missing → BLOCK。
        - receipt.receipt_status not ready → BLOCK。
        - preparation capability unavailable → BLOCK。
        ALLOW：valid receipt → 复用已有 CanarySubmissionPreparationBoundary.prepare_submission()，
              映射 CanarySubmissionPreparationResult.preparation_status → SUBMISSION_PREPARATION_READY。
        """
        # A. request missing → BLOCK。
        if request is None:
            return self._block(_MISSING_REQUEST_REASON)
        # B. verification receipt missing → BLOCK。
        verification_receipt = getattr(request, "verification_receipt", None)
        if verification_receipt is None:
            return self._block(_MISSING_RECEIPT_REASON)
        # C. receipt status not ready → BLOCK。
        if getattr(verification_receipt, "receipt_status", "") != VERIFICATION_RECEIPT_READY:
            return self._block(f"{_NOT_READY_REASON}: {getattr(verification_receipt, 'receipt_status', '')}")
        # D. preparation capability unavailable → BLOCK。
        if self._canary_submission_preparation_capability_boundary is None:
            return self._block(_UNAVAILABLE_REASON)
        # Gap 1：透传真实 Finding（仅读取，不修改）。
        finding = getattr(request, "finding", None)
        # E. ALLOW：复用 CanarySubmissionPreparationBoundary.prepare_submission（只建准备契约，
        #    不进入真实 submission / 不生成 Finding / 不提交 bounty）。
        result = (
            self._canary_submission_preparation_capability_boundary.prepare_submission(
                verification_receipt, finding=finding
            )
        )
        if getattr(result, "preparation_status", "") != SUBMISSION_PREPARATION_READY:
            return self._block(getattr(result, "reason", _UNAVAILABLE_REASON))
        return result

    @staticmethod
    def _block(reason: str) -> CanarySubmissionPreparationResult:
        """Fail-Closed：构造一个 BLOCK 提交准备结果合同结果。"""
        return CanarySubmissionPreparationResult(
            evidence_id="",
            target_identity="",
            scope="",
            preparation_status=SUBMISSION_PREPARATION_BLOCKED,
            reason=reason,
        )
