# -*- coding: utf-8 -*-
"""
Canary Finding Promotion Handoff Integration 边界（Phase 10-D = Canary Finding Promotion Handoff Integration Contract）。

复用已有 FindingPromotionHandoffBoundary，连接：
FindingPromotionDecision -> PromotionHandoffRequest -> PromotionHandoffRef。

原则：
  - 复用已有 FindingPromotionHandoffBoundary（不新建 handoff 机制 / 不直接 Finding() / 不直接 FindingStore / 不绕过边界）。
  - handoff 只是交接引用（PromotionHandoffRef），不执行真实晋级。

禁止：新建 handoff 机制 / 直接 Finding() / 直接 FindingStore / 绕过 FindingPromotionHandoffBoundary /
进入 Bounty Submission / PromotionGate.promote() / IndependentVerifier.verify() / PromotionStore.write() / live target。

依赖方向（单向）：
    Controller -> RuntimeBoundary -> CanaryFindingPromotionHandoffAdapter -> FindingPromotionHandoffBoundary

严格限制：
  - 不复制 scope / identity 校验；不重复授权。
  - 不调用 bounty API；不创建真实 Finding；不持久化；不触碰真实网络。

Fail-Closed（handoff）：
  - request is None → BLOCK。
  - finding_promotion_decision missing → BLOCK。
  - promotion decision invalid（status != PROMOTION_READY）→ BLOCK。
  - handoff boundary unavailable → BLOCK。
ALLOW（HANDOFF_READY）：
  - valid FindingPromotionDecision → 委托已有 FindingPromotionHandoffBoundary.evaluate()，
    映射 PromotionHandoffRef.handoff_status → HANDOFF_READY。

禁止：import findings / FindingStore / PromotionGate / IndependentVerifier / EvidenceBinding；
调用 PromotionGate.promote() / check_promotable() / IndependentVerifier.verify()；
创建真实 Finding；写入 PromotionStore；调用 bounty API；触网；读 filesystem。
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

# 复用已有 FindingPromotionHandoffBoundary 的状态常量。
from axiom.brain.canary_finding_promotion_handoff import (  # noqa: E402
    HANDOFF_READY,
    HANDOFF_BLOCKED,
    FindingPromotionHandoffBoundary,
    PromotionHandoffRef,
)

# promotion 就绪状态常量（透传 finding_promotion_decision.status，来自 Phase 10-C）。
PROMOTION_READY_STATUS = "PROMOTION_READY"

# Fail-Closed 原因。
_MISSING_REQUEST_REASON = "missing canary finding promotion handoff request"
_MISSING_DECISION_REASON = "missing canary finding promotion decision"
_INVALID_DECISION_REASON = "finding promotion decision invalid"


@dataclass(frozen=True)
class CanaryFindingPromotionHandoffRequest:
    """Canary finding promotion 交接请求（frozen，禁止外部修改）。"""

    finding_promotion_decision: Any


@dataclass(frozen=True)
class CanaryFindingPromotionHandoffResult:
    """Canary finding promotion 交接结果（frozen，禁止外部修改）。"""

    handoff_status: str
    promotion_handoff_ref: Any
    reason: str


class CanaryFindingPromotionHandoffAdapter:
    """FindingPromotionDecision -> PromotionHandoffRef 转换（复用已有 FindingPromotionHandoffBoundary，不新建 handoff 机制）。

    __slots__ = ("_finding_promotion_handoff_boundary",)：adapter 持有注入的 FindingPromotionHandoffBoundary。
    """

    __slots__ = ("_finding_promotion_handoff_boundary",)

    def __init__(self, finding_promotion_handoff_boundary: Any = None) -> None:
        # 复用已有 FindingPromotionHandoffBoundary（duck typing；不新建 handoff 机制 / 不直接构造 / 不直接 findings store）。
        self._finding_promotion_handoff_boundary = finding_promotion_handoff_boundary

    def handoff(self, request: Any) -> CanaryFindingPromotionHandoffResult:
        """CanaryFindingPromotionHandoffRequest -> CanaryFindingPromotionHandoffResult（Fail-Closed，复用 FindingPromotionHandoffBoundary）。

        - request is None → BLOCK。
        - finding_promotion_decision missing → BLOCK。
        - promotion decision invalid（status != PROMOTION_READY）→ BLOCK。
        - handoff boundary unavailable → BLOCK。
        ALLOW：valid FindingPromotionDecision → 复用已有 FindingPromotionHandoffBoundary.evaluate()，
              映射 PromotionHandoffRef.handoff_status → HANDOFF_READY。
        """
        # A. request is None → BLOCK。
        if request is None:
            return self._block(_MISSING_REQUEST_REASON)
        # B. finding_promotion_decision missing → BLOCK。
        finding_promotion_decision = getattr(request, "finding_promotion_decision", None)
        if finding_promotion_decision is None:
            return self._block(_MISSING_DECISION_REASON)
        # C. promotion decision invalid（status != PROMOTION_READY）→ BLOCK。
        decision_status = getattr(finding_promotion_decision, "status", "")
        if decision_status != PROMOTION_READY_STATUS:
            return self._block(f"{_INVALID_DECISION_REASON}: {decision_status}")
        # D. ALLOW：复用已有 FindingPromotionHandoffBoundary —— 委托已有 FindingPromotionHandoffBoundary.evaluate()
        #    生成 PromotionHandoffRef（只产生交接引用，不既接 PromotionGate / IndependentVerifier、
        #    不创建真实 Finding、不持久化、不进入 Bounty Submission、不触网、不既接 promotion store）。
        if self._finding_promotion_handoff_boundary is None:
            return self._block("no existing promotion handoff boundary wired")
        promotion_handoff_ref: PromotionHandoffRef = self._finding_promotion_handoff_boundary.evaluate(finding_promotion_decision)
        return CanaryFindingPromotionHandoffResult(
            handoff_status=getattr(promotion_handoff_ref, "handoff_status", HANDOFF_READY),
            promotion_handoff_ref=promotion_handoff_ref,
            reason=str(getattr(promotion_handoff_ref, "reason", "")),
        )

    @staticmethod
    def _block(reason: str) -> CanaryFindingPromotionHandoffResult:
        """Fail-Closed：构造一个 BLOCK finding promotion 交接结果。"""
        return CanaryFindingPromotionHandoffResult(
            handoff_status=HANDOFF_BLOCKED,
            promotion_handoff_ref=None,
            reason=reason,
        )
