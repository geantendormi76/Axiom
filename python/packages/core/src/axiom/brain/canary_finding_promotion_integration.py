# -*- coding: utf-8 -*-
"""
Canary Finding Promotion Integration 边界（Phase 10-C = Canary Finding Promotion Integration Contract）。

复用已有 FindingPromotionBoundary，连接：
FindingCandidateRef -> FindingPromotionRequest -> FindingPromotionDecision。

原则：
  - 复用已有 FindingPromotionBoundary（不新建 Finding model / 不直接 Finding() / 不直接 FindingStore / 不绕过边界）。
  - PROMOTION_READY != Finding：只产生裁决（FindingPromotionDecision），不创建真实 Finding。

禁止：新建 Finding model / 直接 Finding() / 直接 FindingStore / 绕过 FindingPromotionBoundary /
进入 Bounty Submission / PromotionGate.promote() / IndependentVerifier.verify() / FindingStore.write() /
live target。

依赖方向（单向）：
    Controller -> RuntimeBoundary -> CanaryFindingPromotionAdapter -> FindingPromotionBoundary

严格限制：
  - 不复制 scope / identity 校验；不重复授权。
  - 不调用 bounty API；不创建真实 Finding；不持久化；不触碰真实网络。

Fail-Closed（promote_candidate）：
  - request is None → BLOCK。
  - finding_candidate_ref missing → BLOCK。
  - candidate invalid（status != CANDIDATE_READY）→ BLOCK。
  - promotion decision unavailable → BLOCK。
ALLOW（PROMOTION_READY）：
  - valid FindingCandidateRef → 委托已有 FindingPromotionBoundary.evaluate()，
    映射 FindingPromotionDecision.status → PROMOTION_READY。

禁止：import findings / FindingStore / PromotionGate / IndependentVerifier / EvidenceBinding；
调用 PromotionGate.promote() / check_promotable() / IndependentVerifier.verify()；
创建真实 Finding；写入 FindingStore；调用 bounty API；触网；读 filesystem。
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

# 复用已有 FindingPromotionBoundary 的状态常量。
from axiom.brain.canary_finding_promotion import (  # noqa: E402
    PROMOTION_READY,
    PROMOTION_BLOCKED,
    FindingPromotionBoundary,
    FindingPromotionDecision,
)

# candidate 就绪状态常量（透传 finding_candidate_ref.status，来自 Phase 10-B）。
CANDIDATE_READY_STATUS = "CANDIDATE_READY"

# Fail-Closed 原因。
_MISSING_REQUEST_REASON = "missing canary finding promotion request"
_MISSING_CANDIDATE_REASON = "missing canary finding candidate ref"
_INVALID_CANDIDATE_REASON = "finding candidate invalid"


@dataclass(frozen=True)
class CanaryFindingPromotionRequest:
    """Canary finding promotion 请求（frozen，禁止外部修改）。"""

    finding_candidate_ref: Any


@dataclass(frozen=True)
class CanaryFindingPromotionResult:
    """Canary finding promotion 结果（frozen，禁止外部修改）。"""

    promotion_status: str
    finding_promotion_decision: Any
    reason: str


class CanaryFindingPromotionAdapter:
    """FindingCandidateRef -> FindingPromotionDecision 转换（复用已有 FindingPromotionBoundary，不新建 Finding model）。

    __slots__ = ("_finding_promotion_boundary",)：adapter 持有注入的 FindingPromotionBoundary。
    """

    __slots__ = ("_finding_promotion_boundary",)

    def __init__(self, finding_promotion_boundary: Any = None) -> None:
        # 复用已有 FindingPromotionBoundary（duck typing；不新建 Finding model / 不直接构造 / 不直接 findings store）。
        self._finding_promotion_boundary = finding_promotion_boundary

    def promote_candidate(self, request: Any) -> CanaryFindingPromotionResult:
        """CanaryFindingPromotionRequest -> CanaryFindingPromotionResult（Fail-Closed，复用 FindingPromotionBoundary）。

        - request is None → BLOCK。
        - finding_candidate_ref missing → BLOCK。
        - candidate invalid（status != CANDIDATE_READY）→ BLOCK。
        - promotion decision unavailable → BLOCK。
        ALLOW：valid FindingCandidateRef → 委托已有 FindingPromotionBoundary.evaluate()，
              映射 FindingPromotionDecision.status → PROMOTION_READY。
        """
        # A. request is None → BLOCK。
        if request is None:
            return self._block(_MISSING_REQUEST_REASON)
        # B. finding_candidate_ref missing → BLOCK。
        finding_candidate_ref = getattr(request, "finding_candidate_ref", None)
        if finding_candidate_ref is None:
            return self._block(_MISSING_CANDIDATE_REASON)
        # C. candidate invalid（status != CANDIDATE_READY）→ BLOCK。
        candidate_status = getattr(finding_candidate_ref, "status", "")
        if candidate_status != CANDIDATE_READY_STATUS:
            return self._block(f"{_INVALID_CANDIDATE_REASON}: {candidate_status}")
        # E. ALLOW：复用已有 FindingPromotionBoundary —— 委托已有 FindingPromotionBoundary.evaluate()
        #    生成 FindingPromotionDecision（只产生裁决，不创建真实 Finding、不持久化、不调用 findings store、
        #    不进入 Bounty Submission、不触网、不既接 PromotionGate）。
        if self._finding_promotion_boundary is None:
            return self._block("no existing finding promotion boundary wired")
        finding_promotion_decision: FindingPromotionDecision = self._finding_promotion_boundary.evaluate(finding_candidate_ref)
        return CanaryFindingPromotionResult(
            promotion_status=getattr(finding_promotion_decision, "status", PROMOTION_READY),
            finding_promotion_decision=finding_promotion_decision,
            reason=str(getattr(finding_promotion_decision, "reason", "")),
        )

    @staticmethod
    def _block(reason: str) -> CanaryFindingPromotionResult:
        """Fail-Closed：构造一个 BLOCK finding promotion 结果。"""
        return CanaryFindingPromotionResult(
            promotion_status="BLOCK",
            finding_promotion_decision=None,
            reason=reason,
        )
