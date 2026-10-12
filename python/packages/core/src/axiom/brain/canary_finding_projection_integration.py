# -*- coding: utf-8 -*-
"""
Canary Finding Projection Integration 边界（Phase 10-B = Canary Finding Projection Integration Contract）。

复用已有 FindingProjectionBoundary，连接：
CanaryEvidenceCommitResult -> FindingProjectionRequest -> FindingCandidateRef。

原则：
  - 复用已有 FindingProjectionBoundary（不新建 Finding model / 不直接 Finding() / 不直接 FindingStore / 不绕过边界）。
  - Candidate != Finding：只产生投影引用（FindingCandidateRef），不生成正式 Finding。

禁止：新建 Finding model / 直接 Finding() / 直接 FindingStore / 绕过 FindingProjectionBoundary /
进入 Bounty Submission / PromotionGate.promote() / IndependentVerifier.verify() / EvidenceStore.write()。

依赖方向（单向）：
    Controller -> RuntimeBoundary -> CanaryFindingProjectionAdapter -> FindingProjectionBoundary

严格限制：
  - 不复制 scope / identity 校验；不重复授权。
  - 不调用 bounty API；不生成正式 Finding；不持久化；不触碰真实网络。

Fail-Closed（project）：
  - request is None → BLOCK。
  - evidence_commit_result is None → BLOCK。
  - commit_status != EVIDENCE_COMMIT_READY → BLOCK。
  - evidence_commit_ref missing → BLOCK。
ALLOW（FINDING_PROJECTION_READY）：
  - valid EvidenceCommitRef（透传 evidence_commit_result.evidence_commit_ref）→ 委托已有
    FindingProjectionBoundary.project()，映射 FindingCandidateRef.status → FINDING_PROJECTION_READY。

禁止：import findings / FindingStore / PromotionGate / IndependentVerifier / EvidenceBinding；
调用 PromotionGate.promote() / check_promotable() / IndependentVerifier.verify()；
创建正式 Finding；写入 EvidenceStore；调用 bounty API；触网；读 filesystem。
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

# 复用已有 FindingProjectionBoundary 的状态常量。
from axiom.brain.canary_finding_projection import (  # noqa: E402
    CANDIDATE_READY,
    FindingProjectionBoundary,
    FindingCandidateRef,
)

# finding 投影就绪状态。
FINDING_PROJECTION_READY = "FINDING_PROJECTION_READY"

# 未就绪 / 失败状态。
FINDING_PROJECTION_BLOCKED = "BLOCK"

# evidence commit 就绪状态常量（透传 evidence_commit_result.commit_status，来自 Phase 10-A）。
EVIDENCE_COMMIT_READY_STATUS = "EVIDENCE_COMMIT_READY"

# Fail-Closed 原因。
_MISSING_REQUEST_REASON = "missing canary finding projection request"
_MISSING_EVIDENCE_COMMIT_REASON = "missing canary evidence commit result"
_NOT_COMMITTED_REASON = "evidence commit not ready"
_MISSING_EVIDENCE_COMMIT_REF_REASON = "missing evidence commit ref"


@dataclass(frozen=True)
class CanaryFindingProjectionRequest:
    """Canary finding 投影请求（frozen，禁止外部修改）。"""

    evidence_commit_result: Any


@dataclass(frozen=True)
class CanaryFindingProjectionResult:
    """Canary finding 投影结果（frozen，禁止外部修改）。"""

    projection_status: str
    finding_candidate_ref: Any
    reason: str


class CanaryFindingProjectionAdapter:
    """CanaryEvidenceCommitResult -> FindingCandidateRef 转换（复用已有 FindingProjectionBoundary，不新建 Finding model）。

    __slots__ = ("_finding_projection_boundary",)：adapter 持有注入的 FindingProjectionBoundary。
    """

    __slots__ = ("_finding_projection_boundary",)

    def __init__(self, finding_projection_boundary: Any = None) -> None:
        # 复用已有 FindingProjectionBoundary（duck typing；不新建 Finding model / 不直接构造 / 不直接 findings store）。
        self._finding_projection_boundary = finding_projection_boundary

    def project(self, request: Any) -> CanaryFindingProjectionResult:
        """CanaryFindingProjectionRequest -> CanaryFindingProjectionResult（Fail-Closed，复用 FindingProjectionBoundary）。

        - request is None → BLOCK。
        - evidence_commit_result is None → BLOCK。
        - commit_status != EVIDENCE_COMMIT_READY → BLOCK。
        - evidence_commit_ref missing → BLOCK。
        ALLOW：valid EvidenceCommitRef → 透传 evidence_commit_result.evidence_commit_ref 到
              已有 FindingProjectionBoundary.project()，映射 FindingCandidateRef.status → FINDING_PROJECTION_READY。
        """
        # A. request is None → BLOCK。
        if request is None:
            return self._block(_MISSING_REQUEST_REASON)
        # B. evidence_commit_result is None → BLOCK。
        evidence_commit_result = getattr(request, "evidence_commit_result", None)
        if evidence_commit_result is None:
            return self._block(_MISSING_EVIDENCE_COMMIT_REASON)
        # C. commit_status != EVIDENCE_COMMIT_READY → BLOCK。
        commit_status = getattr(evidence_commit_result, "commit_status", "")
        if commit_status != EVIDENCE_COMMIT_READY_STATUS:
            return self._block(f"{_NOT_COMMITTED_REASON}: {commit_status}")
        # D. evidence_commit_ref missing → BLOCK。
        evidence_commit_ref = getattr(evidence_commit_result, "evidence_commit_ref", None)
        if evidence_commit_ref is None:
            return self._block(_MISSING_EVIDENCE_COMMIT_REF_REASON)
        # E. ALLOW：复用已有 FindingProjectionBoundary —— 透传 evidence_commit_ref（证据 commit 引用）
        #    委托已有 FindingProjectionBoundary.project() 生成 FindingCandidateRef（只产生投影引用，
        #    不生成正式 Finding、不持久化、不调用 findings store、不进入 Bounty Submission、不触网）。
        if self._finding_projection_boundary is None:
            return self._block("no existing finding projection boundary wired")
        finding_candidate_ref: FindingCandidateRef = self._finding_projection_boundary.project(evidence_commit_ref)
        existing_status = getattr(finding_candidate_ref, "status", "")
        return CanaryFindingProjectionResult(
            projection_status=FINDING_PROJECTION_READY if existing_status == CANDIDATE_READY else FINDING_PROJECTION_BLOCKED,
            finding_candidate_ref=finding_candidate_ref,
            reason=str(getattr(finding_candidate_ref, "reason", "")),
        )

    @staticmethod
    def _block(reason: str) -> CanaryFindingProjectionResult:
        """Fail-Closed：构造一个 BLOCK finding 投影结果。"""
        return CanaryFindingProjectionResult(
            projection_status=FINDING_PROJECTION_BLOCKED,
            finding_candidate_ref=None,
            reason=reason,
        )
