# -*- coding: utf-8 -*-
"""
Canary Human Authorization Integration 边界（Phase 11-B = Canary Human Authorization Integration Contract）。

复用已有 HumanAuthorizationBoundary，连接：
PromotionExecutionReceipt → HumanAuthorizationRequest → HumanAuthorizationDecision。

原则：
  - 复用已有 HumanAuthorizationBoundary（不新建 authorization 引擎 / 不新建 authorization 生成器 / 不新建 approval 机制）。
  - authorization 只是进入执行阶段前的人工授权合同（HumanAuthorizationDecision），不执行真实晋级。

禁止：新建 authorization 引擎 / 新建 authorization 生成器 / 新建 approval 机制 / 绕过 HumanAuthorizationBoundary /
进入 Bounty Submission / PromotionGate.promote() / IndependentVerifier.verify() / BountySubmissionPackage / live target。

依赖方向（单向）：
    Controller → RuntimeBoundary → CanaryHumanAuthorizationAdapter → HumanAuthorizationBoundary

严格限制：
  - 不复制 scope / identity 校验；不重复授权。
  - 不调用 bounty API；不创建真实 Finding；不持久化；不触碰真实网络。

Fail-Closed（evaluate）：
  - request is None → BLOCK。
  - promotion_execution_receipt missing → BLOCK。
  - handoff_status != HANDOFF_READY → BLOCK。
  - authorization boundary unavailable → BLOCK。
ALLOW（AUTHORIZATION_READY）：
  - valid PromotionExecutionReceipt → 复用已有 HumanAuthorizationBoundary.evaluate(receipt, authorized=True），
    映射 HumanAuthorizationDecision.status（AUTHORIZATION_GRANTED）→ AUTHORIZATION_READY。

禁止：import findings / FindingStore / PromotionGate / IndependentVerifier / EvidenceBinding；
调用 PromotionGate.promote() / check_promotable() / IndependentVerifier.verify()；
创建真实 Finding；写入 EvidenceStore；调用 bounty API；触网；读 filesystem。
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

# 复用已有 HumanAuthorizationBoundary 的状态常量。
from axiom.brain.canary_human_authorization import (  # noqa: E402
    AUTHORIZATION_GRANTED,
    BLOCK,
    HANDOFF_READY_STATUS,
    HumanAuthorizationBoundary,
    HumanAuthorizationDecision,
)

# 授权就绪状态常量（映射 decision.status → AUTHORIZATION_READY）。
AUTHORIZATION_READY = "AUTHORIZATION_READY"

# Fail-Closed 原因。
_MISSING_REQUEST_REASON = "missing canary human authorization request"
_MISSING_RECEIPT_REASON = "missing canary promotion execution receipt"
_NOT_HANDOFF_READY_REASON = "promotion execution receipt not ready for handoff"


@dataclass(frozen=True)
class CanaryHumanAuthorizationRequest:
    """Canary human authorization 授权请求（frozen，禁止外部修改）。"""

    promotion_execution_receipt: object


@dataclass(frozen=True)
class CanaryHumanAuthorizationResult:
    """Canary human authorization 授权结果（frozen，禁止外部修改）。"""

    authorization_status: str
    human_authorization_decision: object | None
    reason: str


class CanaryHumanAuthorizationAdapter:
    """PromotionExecutionReceipt → HumanAuthorizationDecision 转换（复用已有 HumanAuthorizationBoundary，不新建 authorization 引擎）。

    __slots__ = ("_human_authorization_boundary",)：adapter 持有注入的 HumanAuthorizationBoundary。
    """

    __slots__ = ("_human_authorization_boundary",)

    def __init__(self, human_authorization_boundary: Any = None) -> None:
        # 复用已有 HumanAuthorizationBoundary（duck typing；不新建 authorization 引擎 / 不新建 authorization 生成器 / 不新建 approval 机制）。
        self._human_authorization_boundary = human_authorization_boundary

    def evaluate(self, request: Any) -> CanaryHumanAuthorizationResult:
        """CanaryHumanAuthorizationRequest → CanaryHumanAuthorizationResult（Fail-Closed，复用 HumanAuthorizationBoundary）。

        - request is None → BLOCK。
        - promotion_execution_receipt missing → BLOCK。
        - handoff_status != HANDOFF_READY → BLOCK。
        - authorization boundary unavailable → BLOCK。
        ALLOW：valid PromotionExecutionReceipt → 复用已有 HumanAuthorizationBoundary.evaluate(receipt, authorized=True），
              映射 HumanAuthorizationDecision.status → AUTHORIZATION_READY。
        """
        # A. request is None → BLOCK。
        if request is None:
            return self._block(_MISSING_REQUEST_REASON)
        # B. promotion_execution_receipt missing → BLOCK。
        receipt = getattr(request, "promotion_execution_receipt", None)
        if receipt is None:
            return self._block(_MISSING_RECEIPT_REASON)
        # C. handoff_status != HANDOFF_READY → BLOCK。
        handoff_status = getattr(receipt, "handoff_status", "")
        if handoff_status != HANDOFF_READY_STATUS:
            return self._block(f"{_NOT_HANDOFF_READY_REASON}: {handoff_status}")
        # D. ALLOW：复用已有 HumanAuthorizationBoundary —— 复用已有 HumanAuthorizationBoundary.evaluate(receipt, authorized=True）
        #    生成 HumanAuthorizationDecision（只建立人工授权合同，不既接 PromotionGate / IndependentVerifier 原语、
        #    不创建真实 Finding、不持久化、不访问 store、不既接 EvidenceBinding、不提交 bounty、不触碰真实 Canary）。
        if self._human_authorization_boundary is None:
            return self._block("no existing human authorization boundary wired")
        decision: HumanAuthorizationDecision = self._human_authorization_boundary.evaluate(receipt, authorized=True)
        # 映射 HumanAuthorizationDecision.status（AUTHORIZATION_GRANTED）→ AUTHORIZATION_READY。
        decision_status = getattr(decision, "status", "")
        authorization_status = AUTHORIZATION_READY if decision_status == AUTHORIZATION_GRANTED else decision_status
        return CanaryHumanAuthorizationResult(
            authorization_status=authorization_status,
            human_authorization_decision=decision,
            reason=str(getattr(decision, "reason", "")),
        )

    @staticmethod
    def _block(reason: str) -> CanaryHumanAuthorizationResult:
        """Fail-Closed：构造一个 BLOCK 授权结果。"""
        return CanaryHumanAuthorizationResult(
            authorization_status=BLOCK,
            human_authorization_decision=None,
            reason=reason,
        )
