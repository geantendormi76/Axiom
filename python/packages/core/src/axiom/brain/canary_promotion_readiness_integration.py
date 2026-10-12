# -*- coding: utf-8 -*-
"""
Canary Promotion Readiness Integration 边界（Phase 10-E = Canary Promotion Readiness Integration Contract）。

复用已有 PromotionReadinessValidator，连接：
PromotionHandoffRef -> PromotionReadinessRequest -> PromotionReadinessReceipt。

原则：
  - 复用已有 PromotionReadinessValidator（不新建 readiness 引擎 / 不新建 receipt 生成器 / 不新建 approval 机制）。
  - readiness 只是就绪性校验（PromotionReadinessReceipt），不执行真实晋级。

禁止：新建 readiness 引擎 / 新建 receipt 生成器 / 新建 approval 机制 / 绕过 PromotionReadinessValidator /
进入 Bounty Submission / PromotionGate.promote() / IndependentVerifier.verify() / BountySubmissionPackage / live target。

依赖方向（单向）：
    Controller -> RuntimeBoundary -> CanaryPromotionReadinessAdapter -> PromotionReadinessValidator

严格限制：
  - 不复制 scope / identity 校验；不重复授权。
  - 不调用 bounty API；不创建真实 Finding；不持久化；不触碰真实网络。

Fail-Closed（evaluate）：
  - request is None → BLOCK。
  - promotion_handoff_ref missing → BLOCK。
  - handoff state invalid（handoff_status != READY_FOR_EXISTING_PROMOTION_PIPELINE）→ BLOCK。
  - readiness boundary unavailable → BLOCK。
ALLOW（PROMOTION_READY）：
  - valid PromotionHandoffRef → 复用已有 PromotionReadinessValidator.validate()，
    映射 PromotionReadinessReceipt.status → PROMOTION_READY。

禁止：import findings / FindingStore / PromotionGate / IndependentVerifier / EvidenceBinding；
调用 PromotionGate.promote() / check_promotable() / IndependentVerifier.verify()；
创建真实 Finding；写入 EvidenceStore；调用 bounty API；触网；读 filesystem。
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

# 复用已有 PromotionReadinessValidator 的状态常量。
from axiom.brain.canary_promotion_readiness import (  # noqa: E402
    PROMOTION_READY,
    PROMOTION_BLOCKED,
    HANDOFF_READY_STATUS,
    PromotionReadinessValidator,
    PromotionReadinessReceipt,
)

# Fail-Closed 原因。
_MISSING_REQUEST_REASON = "missing canary promotion readiness request"
_MISSING_HANDOFF_REASON = "missing canary promotion handoff ref"
_INVALID_HANDOFF_REASON = "promotion handoff state invalid"


@dataclass(frozen=True)
class CanaryPromotionReadinessRequest:
    """Canary promotion readiness 就绪性请求（frozen，禁止外部修改）。"""

    promotion_handoff_ref: Any


@dataclass(frozen=True)
class CanaryPromotionReadinessResult:
    """Canary promotion readiness 就绪性结果（frozen，禁止外部修改）。"""

    readiness_status: str
    promotion_readiness_receipt: Any
    reason: str


class CanaryPromotionReadinessAdapter:
    """PromotionHandoffRef -> PromotionReadinessReceipt 转换（复用已有 PromotionReadinessValidator，不新建 readiness 引擎）。

    __slots__ = ("_promotion_readiness_boundary",)：adapter 持有注入的 PromotionReadinessValidator。
    """

    __slots__ = ("_promotion_readiness_boundary",)

    def __init__(self, promotion_readiness_boundary: Any = None) -> None:
        # 复用已有 PromotionReadinessValidator（duck typing；不新建 readiness 引擎 / 不新建 receipt 生成器 / 不新建 approval 机制）。
        self._promotion_readiness_boundary = promotion_readiness_boundary

    def evaluate(self, request: Any) -> CanaryPromotionReadinessResult:
        """CanaryPromotionReadinessRequest -> CanaryPromotionReadinessResult（Fail-Closed，复用 PromotionReadinessValidator）。

        - request is None → BLOCK。
        - promotion_handoff_ref missing → BLOCK。
        - handoff state invalid（handoff_status != READY_FOR_EXISTING_PROMOTION_PIPELINE）→ BLOCK。
        - readiness boundary unavailable → BLOCK。
        ALLOW：valid PromotionHandoffRef → 复用已有 PromotionReadinessValidator.validate()，
              映射 PromotionReadinessReceipt.status → PROMOTION_READY。
        """
        # A. request is None → BLOCK。
        if request is None:
            return self._block(_MISSING_REQUEST_REASON)
        # B. promotion_handoff_ref missing → BLOCK。
        promotion_handoff_ref = getattr(request, "promotion_handoff_ref", None)
        if promotion_handoff_ref is None:
            return self._block(_MISSING_HANDOFF_REASON)
        # C. handoff state invalid（handoff_status != READY_FOR_EXISTING_PROMOTION_PIPELINE）→ BLOCK。
        handoff_status = getattr(promotion_handoff_ref, "handoff_status", "")
        if handoff_status != HANDOFF_READY_STATUS:
            return self._block(f"{_INVALID_HANDOFF_REASON}: {handoff_status}")
        # D. ALLOW：复用已有 PromotionReadinessValidator —— 复用已有 PromotionReadinessValidator.validate()
        #    生成 PromotionReadinessReceipt（只建立就绪性收据，不既接 PromotionGate / IndependentVerifier、
        #    不创建真实 Finding、不持久化、不既接 EvidenceBinding、不进入 Bounty Submission、不触网）。
        if self._promotion_readiness_boundary is None:
            return self._block("no existing promotion readiness boundary wired")
        promotion_readiness_receipt: PromotionReadinessReceipt = self._promotion_readiness_boundary.validate(promotion_handoff_ref)
        return CanaryPromotionReadinessResult(
            readiness_status=getattr(promotion_readiness_receipt, "status", PROMOTION_READY),
            promotion_readiness_receipt=promotion_readiness_receipt,
            reason=str(getattr(promotion_readiness_receipt, "reason", "")),
        )

    @staticmethod
    def _block(reason: str) -> CanaryPromotionReadinessResult:
        """Fail-Closed：构造一个 BLOCK promotion readiness 结果。"""
        return CanaryPromotionReadinessResult(
            readiness_status=PROMOTION_BLOCKED,
            promotion_readiness_receipt=None,
            reason=reason,
        )
