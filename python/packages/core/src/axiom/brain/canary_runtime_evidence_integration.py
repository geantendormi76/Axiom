# -*- coding: utf-8 -*-
"""
Canary Runtime Evidence Integration 模块（Phase 11-J = Canary Runtime Evidence Integration Contract）。

复用已有 CanaryRuntimeExecutionReceipt（Phase 11-I）与 Evidence boundary 模式：
CanaryRuntimeExecutionReceipt -> CanaryRuntimeEvidenceRequest -> CanaryRuntimeEvidence。

本阶段定位：Evidence Preparation Contract（将运行时回执转换为证据准备契约，仅生成 CanaryRuntimeEvidence）。
本阶段不是：创建 Finding / 写入 EvidenceStore / 提交 bounty / 真实运行时执行。

架构意图：将运行时回执转换为证据准备契约（Convert runtime receipt into evidence preparation contract）。

原则：
  - 复用 Evidence boundary 模式（frozen dataclass / Fail-Closed / duck typing）；
    不新建 Finding / 不写入 EvidenceStore / 不新建 evidence store writer。
  - 不复制 Phase 11-I CanaryRuntimeExecutionReceiptBoundary 的 Fail-Closed 判定；
    通过 duck typing 复用 CanaryRuntimeEvidenceBoundary.prepare_evidence（不新建 evidence 引擎）。
  - 不重新授权：Receipt 已在上游完成（Phase 11-I）；本阶段不重新授权、
    不新增 authorization 字段、不复制 scope/identity 校验。

禁止：新建 Finding / 新建 FindingStore / 写入 EvidenceStore / 绕过
CanaryRuntimeEvidenceBoundary / 进入 Bounty Submission / PromotionGate.promote() /
IndependentVerifier.verify() / BountySubmissionPackage / live target / 真实运行时执行。

禁止：requests/httpx/socket/urllib / filesystem / Finding() / FindingStore / submit_bounty /
PromotionGate / IndependentVerifier / authorized_canary.json。

依赖方向（单向）：
    CanaryRuntimeEvidenceIntegrationAdapter -> CanaryRuntimeEvidenceBoundary
"""

from dataclasses import dataclass
from typing import Any, Optional

from axiom.brain.canary_runtime_execution_receipt import (  # noqa: F401
    RUNTIME_EXECUTION_RECEIPT_READY,
    CanaryRuntimeExecutionReceipt,
)

# 证据准备就绪状态常量。
RUNTIME_EVIDENCE_READY = "RUNTIME_EVIDENCE_READY"
RUNTIME_EVIDENCE_READY_STATUS = RUNTIME_EVIDENCE_READY

# 未就绪 / 失败状态。
RUNTIME_EVIDENCE_BLOCKED = "BLOCK"

# Fail-Closed 原因。
_MISSING_REQUEST_REASON = "missing canary runtime evidence request"
_MISSING_RECEIPT_REASON = "missing canary runtime execution receipt"
_NOT_READY_REASON = "canary runtime execution receipt not ready"
_UNAVAILABLE_REASON = "canary runtime evidence capability unavailable"

# 哨兵：区分「无参构造（缺省复用 CanaryRuntimeEvidenceBoundary）」与「显式 None（禁用 → BLOCK）」。
_UNSET = object()


# ---------------------------------------------------------------------------
# 不可变数据合同
# ---------------------------------------------------------------------------
@dataclass(frozen=True)
class CanaryRuntimeEvidenceRequest:
    """Canary 运行时证据请求合同：携带上游运行时回执（Phase 11-I 产物）。"""

    runtime_receipt: Any


@dataclass(frozen=True)
class CanaryRuntimeEvidence:
    """Canary 运行时证据准备合同（frozen，禁止外部修改）。

    evidence_status ∈ {"BLOCK", "RUNTIME_EVIDENCE_READY"}。
    """

    receipt_id: str
    runtime_reference: str
    target_identity: str
    scope: str
    evidence_status: str = ""  # "BLOCK" | "RUNTIME_EVIDENCE_READY"
    reason: str = ""


# ---------------------------------------------------------------------------
# Evidence capability（只建 CanaryRuntimeEvidence 准备契约，不写入 EvidenceStore / 不生成 Finding）
# ---------------------------------------------------------------------------
class CanaryRuntimeEvidenceBoundary:
    """CanaryRuntimeExecutionReceipt -> CanaryRuntimeEvidence 转换（只建证据准备契约，不写入 EvidenceStore）。

    __slots__ = ()：capability 为无状态转换，禁止实例化后新增属性。
    只读 pulling receipt 字段；不修改 source；不生成 Finding；不提交 bounty。
    """

    __slots__ = ()

    def prepare_evidence(self, receipt: Any) -> CanaryRuntimeEvidence:
        """将 CanaryRuntimeExecutionReceipt 装配为 CanaryRuntimeEvidence（Fail-Closed）。

        - receipt is None → BLOCK。
        - receipt.receipt_status != RUNTIME_EXECUTION_RECEIPT_READY → BLOCK。
        ALLOW：valid receipt → RUNTIME_EVIDENCE_READY（只建证据准备契约，不写入 EvidenceStore、
              不生成 Finding、不提交 bounty、不触网、不读 filesystem）。
        """
        # A. receipt missing → BLOCK。
        if receipt is None:
            return self._block(_MISSING_RECEIPT_REASON)
        # B. receipt status invalid → BLOCK。
        if getattr(receipt, "receipt_status", "") != RUNTIME_EXECUTION_RECEIPT_READY:
            return self._block(f"{_NOT_READY_REASON}: {getattr(receipt, 'receipt_status', '')}")
        # C. ALLOW：只建证据准备契约（透传 receipt 字段，不修改、不写入 EvidenceStore、
        #    不生成 Finding、不提交 bounty）。
        return CanaryRuntimeEvidence(
            receipt_id=str(getattr(receipt, "receipt_id", "")),
            runtime_reference=str(getattr(receipt, "runtime_reference", "")),
            target_identity=str(getattr(receipt, "target_identity", "")),
            scope=str(getattr(receipt, "scope", "")),
            evidence_status=RUNTIME_EVIDENCE_READY,
            reason="canary runtime evidence prepared for existing authorized receipt",
        )

    @staticmethod
    def _block(reason: str) -> CanaryRuntimeEvidence:
        """Fail-Closed：构造一个 BLOCK 运行时证据准备合同。"""
        return CanaryRuntimeEvidence(
            receipt_id="",
            runtime_reference="",
            target_identity="",
            scope="",
            evidence_status=RUNTIME_EVIDENCE_BLOCKED,
            reason=reason,
        )


# ---------------------------------------------------------------------------
# CanaryRuntimeEvidenceIntegrationAdapter
# ---------------------------------------------------------------------------
class CanaryRuntimeEvidenceIntegrationAdapter:
    """
    CanaryRuntimeExecutionReceipt -> CanaryRuntimeEvidence 集成边界。

    复用 CanaryRuntimeEvidenceBoundary.prepare_evidence（duck typing）：
      - request is None → BLOCK
      - runtime_receipt missing → BLOCK
      - receipt.receipt_status invalid → BLOCK
      - evidence capability (boundary) is None → BLOCK
      - 其余 → RUNTIME_EVIDENCE_READY（复用 CanaryRuntimeEvidenceBoundary.prepare_evidence，
              只建证据准备契约，不写入 EvidenceStore / 不生成 Finding / 不提交 bounty）
    """

    __slots__ = ("_canary_runtime_evidence_capability_boundary",)

    def __init__(self, canary_runtime_evidence_capability_boundary=_UNSET):
        # 缺省复用已有 CanaryRuntimeEvidenceBoundary（Phase 11-J）：无参构造即具备证据集成能力；
        # 显式 None 才禁用（Fail-Closed BLOCK，见 test_05）。
        if canary_runtime_evidence_capability_boundary is _UNSET:
            self._canary_runtime_evidence_capability_boundary = CanaryRuntimeEvidenceBoundary()
        else:
            self._canary_runtime_evidence_capability_boundary = (
                canary_runtime_evidence_capability_boundary
            )

    def prepare_evidence(self, request: Any) -> CanaryRuntimeEvidence:
        """CanaryRuntimeEvidenceRequest -> CanaryRuntimeEvidence（Fail-Closed，复用边界）。

        - request is None → BLOCK。
        - runtime_receipt missing → BLOCK。
        - receipt.receipt_status invalid → BLOCK。
        - evidence capability unavailable → BLOCK。
        ALLOW：valid receipt → 复用已有 CanaryRuntimeEvidenceBoundary.prepare_evidence()，
              映射 CanaryRuntimeEvidence.evidence_status → RUNTIME_EVIDENCE_READY。
        """
        # A. request missing → BLOCK。
        if request is None:
            return self._block(_MISSING_REQUEST_REASON)
        # B. runtime receipt missing → BLOCK。
        runtime_receipt = getattr(request, "runtime_receipt", None)
        if runtime_receipt is None:
            return self._block(_MISSING_RECEIPT_REASON)
        # C. receipt status invalid → BLOCK。
        if getattr(runtime_receipt, "receipt_status", "") != RUNTIME_EXECUTION_RECEIPT_READY:
            return self._block(f"{_NOT_READY_REASON}: {getattr(runtime_receipt, 'receipt_status', '')}")
        # D. evidence capability unavailable → BLOCK。
        if self._canary_runtime_evidence_capability_boundary is None:
            return self._block(_UNAVAILABLE_REASON)
        # E. ALLOW：复用 CanaryRuntimeEvidenceBoundary.prepare_evidence（只建证据准备契约，
        #    不写入 EvidenceStore / 不生成 Finding / 不提交 bounty）。
        evidence = (
            self._canary_runtime_evidence_capability_boundary.prepare_evidence(runtime_receipt)
        )
        if getattr(evidence, "evidence_status", "") != RUNTIME_EVIDENCE_READY:
            return self._block(getattr(evidence, "reason", _UNAVAILABLE_REASON))
        return evidence

    @staticmethod
    def _block(reason: str) -> CanaryRuntimeEvidence:
        """Fail-Closed：构造一个 BLOCK 运行时证据准备合同结果。"""
        return CanaryRuntimeEvidence(
            receipt_id="",
            runtime_reference="",
            target_identity="",
            scope="",
            evidence_status=RUNTIME_EVIDENCE_BLOCKED,
            reason=reason,
        )
