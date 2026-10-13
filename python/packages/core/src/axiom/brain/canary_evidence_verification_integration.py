# -*- coding: utf-8 -*-
"""
Canary Evidence Verification Integration 模块（Phase 11-K = Canary Evidence Verification Integration Contract）。

复用已有 CanaryRuntimeEvidence（Phase 11-J）与 Evidence verification boundary 模式：
CanaryRuntimeEvidence -> CanaryEvidenceVerificationRequest -> CanaryEvidenceVerificationResult。

本阶段定位：Evidence Verification Contract（把运行时证据连接到证据验证结果契约，仅生成
CanaryEvidenceVerificationResult，不进入真实验证）。
本阶段不是：新增 Verifier / VerificationEngine / TruthEngine / 进入真实验证。

架构意图：把 CanaryRuntimeEvidence 连接到 EvidenceVerificationResult（IntegrationAdapter ->
Existing Capability Boundary）。复用 Evidence boundary 模式（frozen dataclass / Fail-Closed /
duck typing）；不新建 Verifier / VerificationEngine / TruthEngine；不重新设计。

原则：
  - 复用 Evidence boundary 模式（frozen dataclass / Fail-Closed / duck typing）；
    不新建 Verifier / VerificationEngine / TruthEngine / 真实验证器。
  - 不复制 Phase 11-J CanaryRuntimeEvidenceBoundary 的 Fail-Closed 判定；
    通过 duck typing 复用 CanaryEvidenceVerificationBoundary.verify（不新建 verification 引擎）。
  - 不重新授权：证据已在上游生成（Phase 11-J）；本阶段不重新授权、不新增 authorization 字段、
    不复制 scope/identity 校验。

禁止：新增 Verifier / VerificationEngine / TruthEngine / 进入真实验证；新建 Finding /
新建 FindingStore / 写入 EvidenceStore / 绕过 CanaryEvidenceVerificationBoundary / 进入
Bounty Submission / PromotionGate.promote() / IndependentVerifier.verify() /
BountySubmissionPackage / live target / 真实运行时执行。

禁止：requests/httpx/socket/urllib / filesystem / Finding() / FindingStore / submit_bounty /
PromotionGate / IndependentVerifier / authorized_canary.json。

依赖方向（单向）：
    CanaryEvidenceVerificationIntegrationAdapter -> CanaryEvidenceVerificationBoundary
"""

from dataclasses import dataclass
from typing import Any, Optional

from axiom.brain.canary_runtime_evidence_integration import (  # noqa: F401
    RUNTIME_EVIDENCE_READY,
    CanaryRuntimeEvidence,
)

# 证据验证就绪状态常量。
EVIDENCE_VERIFICATION_READY = "EVIDENCE_VERIFICATION_READY"
EVIDENCE_VERIFICATION_READY_STATUS = EVIDENCE_VERIFICATION_READY

# 未就绪 / 失败状态。
EVIDENCE_VERIFICATION_BLOCKED = "BLOCK"

# Fail-Closed 原因。
_MISSING_REQUEST_REASON = "missing canary evidence verification request"
_MISSING_EVIDENCE_REASON = "missing canary runtime evidence"
_NOT_READY_REASON = "canary runtime evidence not ready"
_UNAVAILABLE_REASON = "canary evidence verification capability unavailable"

# 哨兵：区分「无参构造（缺省复用 CanaryEvidenceVerificationBoundary）」与「显式 None（禁用 → BLOCK）」。
_UNSET = object()


# ---------------------------------------------------------------------------
# 不可变数据合同
# ---------------------------------------------------------------------------
@dataclass(frozen=True)
class CanaryEvidenceVerificationRequest:
    """Canary 证据验证请求合同：携带上游运行时证据（Phase 11-J 产物）。"""

    runtime_evidence: Any


@dataclass(frozen=True)
class CanaryEvidenceVerificationResult:
    """Canary 证据验证结果合同（frozen，禁止外部修改）。

    verification_status ∈ {"BLOCK", "EVIDENCE_VERIFICATION_READY"}。
    """

    evidence_id: str
    target_identity: str
    scope: str
    verification_status: str = ""  # "BLOCK" | "EVIDENCE_VERIFICATION_READY"
    reason: str = ""


# ---------------------------------------------------------------------------
# Evidence verification capability（只建 CanaryEvidenceVerificationResult 验证契约，不进入真实验证）
# ---------------------------------------------------------------------------
class CanaryEvidenceVerificationBoundary:
    """CanaryRuntimeEvidence -> CanaryEvidenceVerificationResult 转换（只建验证契约，不进入真实验证）。

    __slots__ = ()：capability 为无状态转换，禁止实例化后新增属性。
    只读 pulling evidence 字段；不修改 source；不生成 Finding；不提交 bounty。
    """

    __slots__ = ()

    def verify(self, evidence: Any) -> CanaryEvidenceVerificationResult:
        """将 CanaryRuntimeEvidence 装配为 CanaryEvidenceVerificationResult（Fail-Closed）。

        - evidence is None → BLOCK。
        - evidence.evidence_status != RUNTIME_EVIDENCE_READY → BLOCK。
        ALLOW：valid evidence → EVIDENCE_VERIFICATION_READY（只建验证契约，不进入真实验证、
              不生成 Finding、不提交 bounty、不触网、不读 filesystem）。
        """
        # A. evidence missing → BLOCK。
        if evidence is None:
            return self._block(_MISSING_EVIDENCE_REASON)
        # B. evidence status invalid → BLOCK。
        if getattr(evidence, "evidence_status", "") != RUNTIME_EVIDENCE_READY:
            return self._block(f"{_NOT_READY_REASON}: {getattr(evidence, 'evidence_status', '')}")
        # C. ALLOW：只建验证契约（透传 evidence 字段，不修改、不进入真实验证、
        #    不生成 Finding、不提交 bounty）。
        return CanaryEvidenceVerificationResult(
            evidence_id=str(getattr(evidence, "receipt_id", "")),
            target_identity=str(getattr(evidence, "target_identity", "")),
            scope=str(getattr(evidence, "scope", "")),
            verification_status=EVIDENCE_VERIFICATION_READY,
            reason="canary evidence verification prepared for existing authorized evidence",
        )

    @staticmethod
    def _block(reason: str) -> CanaryEvidenceVerificationResult:
        """Fail-Closed：构造一个 BLOCK 证据验证结果合同。"""
        return CanaryEvidenceVerificationResult(
            evidence_id="",
            target_identity="",
            scope="",
            verification_status=EVIDENCE_VERIFICATION_BLOCKED,
            reason=reason,
        )


# ---------------------------------------------------------------------------
# CanaryEvidenceVerificationIntegrationAdapter
# ---------------------------------------------------------------------------
class CanaryEvidenceVerificationIntegrationAdapter:
    """
    CanaryRuntimeEvidence -> CanaryEvidenceVerificationResult 集成边界。

    复用 CanaryEvidenceVerificationBoundary.verify（duck typing）：
      - request is None → BLOCK
      - runtime_evidence missing → BLOCK
      - evidence.evidence_status invalid → BLOCK
      - verification capability (boundary) is None → BLOCK
      - 其余 → EVIDENCE_VERIFICATION_READY（复用 CanaryEvidenceVerificationBoundary.verify，
            只建验证契约，不进入真实验证 / 不生成 Finding / 不提交 bounty）
    """

    __slots__ = ("_canary_evidence_verification_capability_boundary",)

    def __init__(self, canary_evidence_verification_capability_boundary=_UNSET):
        # 缺省复用已有 CanaryEvidenceVerificationBoundary（Phase 11-K）：无参构造即具备验证集成能力；
        # 显式 None 才禁用（Fail-Closed BLOCK，见 test_05）。
        if canary_evidence_verification_capability_boundary is _UNSET:
            self._canary_evidence_verification_capability_boundary = CanaryEvidenceVerificationBoundary()
        else:
            self._canary_evidence_verification_capability_boundary = (
                canary_evidence_verification_capability_boundary
            )

    def verify(self, request: Any) -> CanaryEvidenceVerificationResult:
        """CanaryEvidenceVerificationRequest -> CanaryEvidenceVerificationResult（Fail-Closed，复用边界）。

        - request is None → BLOCK。
        - runtime_evidence missing → BLOCK。
        - evidence.evidence_status invalid → BLOCK。
        - verification capability unavailable → BLOCK。
        ALLOW：valid evidence → 复用已有 CanaryEvidenceVerificationBoundary.verify()，
              映射 CanaryEvidenceVerificationResult.verification_status → EVIDENCE_VERIFICATION_READY。
        """
        # A. request missing → BLOCK。
        if request is None:
            return self._block(_MISSING_REQUEST_REASON)
        # B. runtime evidence missing → BLOCK。
        runtime_evidence = getattr(request, "runtime_evidence", None)
        if runtime_evidence is None:
            return self._block(_MISSING_EVIDENCE_REASON)
        # C. evidence status invalid → BLOCK。
        if getattr(runtime_evidence, "evidence_status", "") != RUNTIME_EVIDENCE_READY:
            return self._block(f"{_NOT_READY_REASON}: {getattr(runtime_evidence, 'evidence_status', '')}")
        # D. verification capability unavailable → BLOCK。
        if self._canary_evidence_verification_capability_boundary is None:
            return self._block(_UNAVAILABLE_REASON)
        # E. ALLOW：复用 CanaryEvidenceVerificationBoundary.verify（只建验证契约，
        #    不进入真实验证 / 不生成 Finding / 不提交 bounty）。
        result = (
            self._canary_evidence_verification_capability_boundary.verify(runtime_evidence)
        )
        if getattr(result, "verification_status", "") != EVIDENCE_VERIFICATION_READY:
            return self._block(getattr(result, "reason", _UNAVAILABLE_REASON))
        return result

    @staticmethod
    def _block(reason: str) -> CanaryEvidenceVerificationResult:
        """Fail-Closed：构造一个 BLOCK 证据验证结果合同结果。"""
        return CanaryEvidenceVerificationResult(
            evidence_id="",
            target_identity="",
            scope="",
            verification_status=EVIDENCE_VERIFICATION_BLOCKED,
            reason=reason,
        )
