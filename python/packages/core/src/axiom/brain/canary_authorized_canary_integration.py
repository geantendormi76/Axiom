# -*- coding: utf-8 -*-
"""
Canary Authorized Canary Integration 边界（Phase 11-E = Canary Authorized Canary Preparation Contract）。

复用已有 AuthorizedCanaryPreparationBoundary，连接：
RealPromotionExecutionReceipt → CanaryAuthorizationRequest → CanaryAuthorizationReceipt。

原则：
  - 复用已有 AuthorizedCanaryPreparationBoundary（不新建 authorization engine / 不新建 receipt generator / 不新建 approval system）。
  - authorization 只是授权准备合同（CanaryAuthorizationReceipt），不是 Real Live Canary Execution。

禁止：新建 authorization engine / 新建 receipt generator / 新建 approval system / 绕过 AuthorizedCanaryPreparationBoundary /
进入 Real Live Canary Execution / PromotionGate.promote() / IndependentVerifier.verify() / BountySubmissionPackage / live target。

依赖方向（单向）：
    Controller → RuntimeBoundary → CanaryAuthorizedCanaryAdapter → AuthorizedCanaryPreparationBoundary

严格限制：
  - 不复制 scope / identity 校验；不重复授权。
  - 不调用 bounty API；不创建真实 Finding；不持久化；不触碰真实网络；不读 authorized_canary.json。

Fail-Closed（prepare_authorization）：
  - request is None → BLOCK。
  - real_promotion_execution_receipt missing → BLOCK。
  - execution_status != EXECUTION_ACCEPTED → BLOCK。
  - authorization boundary unavailable → BLOCK。
ALLOW（AUTHORIZATION_READY）：
  - valid RealPromotionExecutionReceipt → 复用已有 AuthorizedCanaryPreparationBoundary.evaluate()，
    映射 CanaryAuthorizationReceipt.authorization_status（CANARY_AUTHORIZATION_READY）→ AUTHORIZATION_READY。

禁止：import findings / FindingStore / PromotionGate / IndependentVerifier / EvidenceBinding；
调用 PromotionGate.promote() / check_promotable() / IndependentVerifier.verify()；
创建真实 Finding；写入 EvidenceStore；调用 bounty API；触网；读 filesystem；读 authorized_canary.json。
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

# 复用已有 AuthorizedCanaryPreparationBoundary 的状态常量。
from axiom.brain.canary_authorized_config import (  # noqa: E402
    CANARY_AUTHORIZATION_READY,
    EXECUTION_ACCEPTED_STATUS,
    AuthorizedCanaryPreparationBoundary,
    CanaryAuthorizationReceipt,
)

# 授权就绪状态常量（映射 authorization_receipt.authorization_status → AUTHORIZATION_READY）。
AUTHORIZATION_READY = "AUTHORIZATION_READY"
AUTHORIZATION_BLOCKED = "BLOCK"

# Fail-Closed 原因。
_MISSING_REQUEST_REASON = "missing canary authorized canary request"
_MISSING_RECEIPT_REASON = "missing canary real promotion execution receipt"
_NOT_EXECUTED_REASON = "real promotion not accepted"


@dataclass(frozen=True)
class CanaryAuthorizedCanaryRequest:
    """Canary authorized canary 授权请求（frozen，禁止外部修改）。"""

    real_promotion_execution_receipt: object


@dataclass(frozen=True)
class CanaryAuthorizedCanaryResult:
    """Canary authorized canary 授权结果（frozen，禁止外部修改）。"""

    authorization_status: str
    canary_authorization_receipt: object | None
    reason: str


class CanaryAuthorizedCanaryAdapter:
    """RealPromotionExecutionReceipt → CanaryAuthorizationReceipt 转换（复用已有 AuthorizedCanaryPreparationBoundary，不新建 authorization engine）。

    __slots__ = ("_authorized_canary_preparation_boundary",)：adapter 持有注入的 AuthorizedCanaryPreparationBoundary。
    """

    __slots__ = ("_authorized_canary_preparation_boundary",)

    def __init__(self, authorized_canary_preparation_boundary: Any = None) -> None:
        # 复用已有 AuthorizedCanaryPreparationBoundary（duck typing；不新建 authorization engine / 不新建 receipt generator / 不新建 approval system）。
        self._authorized_canary_preparation_boundary = authorized_canary_preparation_boundary

    def prepare_authorization(self, request: Any) -> CanaryAuthorizedCanaryResult:
        """CanaryAuthorizedCanaryRequest → CanaryAuthorizedCanaryResult（Fail-Closed，复用 AuthorizedCanaryPreparationBoundary）。

        - request is None → BLOCK。
        - real_promotion_execution_receipt missing → BLOCK。
        - execution_status != EXECUTION_ACCEPTED → BLOCK。
        - authorization boundary unavailable → BLOCK。
        ALLOW：valid RealPromotionExecutionReceipt → 复用已有 AuthorizedCanaryPreparationBoundary.evaluate()，
              映射 CanaryAuthorizationReceipt.authorization_status → AUTHORIZATION_READY。
        """
        # 1. request is None → BLOCK。
        if request is None:
            return self._block(_MISSING_REQUEST_REASON)
        # 2. real_promotion_execution_receipt missing → BLOCK。
        receipt = getattr(request, "real_promotion_execution_receipt", None)
        if receipt is None:
            return self._block(_MISSING_RECEIPT_REASON)
        # 3. execution_status != EXECUTION_ACCEPTED → BLOCK。
        if getattr(receipt, "execution_status", "") != EXECUTION_ACCEPTED_STATUS:
            return self._block(f"{_NOT_EXECUTED_REASON}: {getattr(receipt, 'execution_status', '')}")
        # 4. authorization boundary unavailable → BLOCK。
        if self._authorized_canary_preparation_boundary is None:
            return self._block("no existing authorized canary preparation boundary wired")
        # 5. ALLOW：复用已有 AuthorizedCanaryPreparationBoundary —— 复用已有 AuthorizedCanaryPreparationBoundary.evaluate(receipt)
        #    生成 CanaryAuthorizationReceipt（只建立授权准备合同，不既接 PromotionGate / IndependentVerifier 原语、
        #    不创建真实 Finding、不持久化、不访问 store、不既接 EvidenceBinding、不提交 bounty、不触碰真实 Canary、
        #    不读 authorized canary 配置文件）。
        authorization_receipt: CanaryAuthorizationReceipt = self._authorized_canary_preparation_boundary.evaluate(receipt)
        # 映射 CanaryAuthorizationReceipt.authorization_status（CANARY_AUTHORIZATION_READY）→ AUTHORIZATION_READY。
        receipt_status = getattr(authorization_receipt, "authorization_status", "")
        authorization_status = AUTHORIZATION_READY if receipt_status == CANARY_AUTHORIZATION_READY else receipt_status
        return CanaryAuthorizedCanaryResult(
            authorization_status=authorization_status,
            canary_authorization_receipt=authorization_receipt,
            reason=str(getattr(authorization_receipt, "reason", "")),
        )

    @staticmethod
    def _block(reason: str) -> CanaryAuthorizedCanaryResult:
        """Fail-Closed：构造一个 BLOCK 授权结果。"""
        return CanaryAuthorizedCanaryResult(
            authorization_status=AUTHORIZATION_BLOCKED,
            canary_authorization_receipt=None,
            reason=reason,
        )
