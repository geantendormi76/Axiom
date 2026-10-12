# -*- coding: utf-8 -*-
"""
Canary Promotion Execution Receipt Integration 边界（Phase 11-A = Canary Promotion Execution Receipt Integration Contract）。

复用已有 PromotionExecutionHandoffBoundary，连接：
PromotionPipelineExecutionResult → PromotionExecutionRequest → PromotionExecutionReceipt。

原则：
  - 复用已有 PromotionExecutionHandoffBoundary（不新建 receipt 引擎 / 新建 receipt 生成器 / 不新建 approval 机制）。
  - receipt 只是进入执行阶段前的凭证契约（PromotionExecutionReceipt），不执行真实晋级。

禁止：新建 receipt 引擎 / 新建 receipt 生成器 / 新建 approval 机制 / 绕过 PromotionExecutionHandoffBoundary /
进入 Bounty Submission / PromotionGate.promote() / IndependentVerifier.verify() / BountySubmissionPackage / live target。

依赖方向（单向）：
    Controller → RuntimeBoundary → CanaryPromotionExecutionReceiptAdapter → PromotionExecutionHandoffBoundary

严格限制：
  - 不复制 scope / identity 校验；不重复授权。
  - 不调用 bounty API；不创建真实 Finding；不持久化；不触碰真实网络。

Fail-Closed（create_receipt）：
  - request is None → BLOCK。
  - promotion_pipeline_execution_result missing → BLOCK。
  - execution_status != EXECUTION_ALLOWED → BLOCK。
  - execution receipt boundary unavailable → BLOCK。
ALLOW（RECEIPT_READY）：
  - valid PromotionPipelineExecutionResult → 复用已有 PromotionExecutionHandoffBoundary.evaluate()，
    映射 PromotionExecutionReceipt.handoff_status → RECEIPT_READY。

禁止：import findings / FindingStore / PromotionGate / IndependentVerifier / EvidenceBinding；
调用 PromotionGate.promote() / check_promotable() / IndependentVerifier.verify()；
创建真实 Finding；写入 EvidenceStore；调用 bounty API；触网；读 filesystem。
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

# 复用已有 PromotionExecutionHandoffBoundary 的状态常量。
from axiom.brain.canary_promotion_execution_handoff import (  # noqa: E402
    EXECUTION_ALLOWED_STATUS,
    HANDOFF_BLOCKED,
    HANDOFF_READY,
    PromotionExecutionHandoffBoundary,
    PromotionExecutionReceipt,
)

# 凭证就绪状态常量（映射 self.handoff_status → RECEIPT_READY）。
RECEIPT_READY = "RECEIPT_READY"
RECEIPT_BLOCKED = "BLOCK"

# Fail-Closed 原因。
_MISSING_REQUEST_REASON = "missing canary promotion execution receipt request"
_MISSING_RESULT_REASON = "missing canary promotion execution result"
_NOT_ALLOWED_REASON = "promotion execution not allowed"


@dataclass(frozen=True)
class CanaryPromotionExecutionReceiptRequest:
    """Canary promotion execution receipt 凭证请求（frozen，禁止外部修改）。"""

    promotion_pipeline_execution_result: object


@dataclass(frozen=True)
class CanaryPromotionExecutionReceiptResult:
    """Canary promotion execution receipt 凭证结果（frozen，禁止外部修改）。"""

    receipt_status: str
    promotion_execution_receipt: object | None
    reason: str


class CanaryPromotionExecutionReceiptAdapter:
    """PromotionPipelineExecutionResult → PromotionExecutionReceipt 转换（复用已有 PromotionExecutionHandoffBoundary，不新建 receipt 引擎）。

    __slots__ = ("_promotion_execution_handoff_boundary",)：adapter 持有注入的 PromotionExecutionHandoffBoundary。
    """

    __slots__ = ("_promotion_execution_handoff_boundary",)

    def __init__(self, promotion_execution_handoff_boundary: Any = None) -> None:
        # 复用已有 PromotionExecutionHandoffBoundary（duck typing；不新建 receipt 引擎 / 不新建 receipt 生成器 / 不新建 approval 机制）。
        self._promotion_execution_handoff_boundary = promotion_execution_handoff_boundary

    def create_receipt(self, request: Any) -> CanaryPromotionExecutionReceiptResult:
        """CanaryPromotionExecutionReceiptRequest → CanaryPromotionExecutionReceiptResult（Fail-Closed，复用 PromotionExecutionHandoffBoundary）。

        - request is None → BLOCK。
        - promotion_pipeline_execution_result missing → BLOCK。
        - execution_status != EXECUTION_ALLOWED → BLOCK。
        - execution receipt boundary unavailable → BLOCK。
        ALLOW：valid PromotionPipelineExecutionResult → 复用已有 PromotionExecutionHandoffBoundary.evaluate()，
              映射 PromotionExecutionReceipt.handoff_status → RECEIPT_READY。
        """
        # A. request is None → BLOCK。
        if request is None:
            return self._block(_MISSING_REQUEST_REASON)
        # B. promotion_pipeline_execution_result missing → BLOCK。
        promotion_pipeline_execution_result = getattr(request, "promotion_pipeline_execution_result", None)
        if promotion_pipeline_execution_result is None:
            return self._block(_MISSING_RESULT_REASON)
        # C. execution_status != EXECUTION_ALLOWED → BLOCK。
        execution_status = getattr(promotion_pipeline_execution_result, "execution_status", "")
        if execution_status != EXECUTION_ALLOWED_STATUS:
            return self._block(f"{_NOT_ALLOWED_REASON}: {execution_status}")
        # D. ALLOW：复用已有 PromotionExecutionHandoffBoundary —— 复用已有 PromotionExecutionHandoffBoundary.evaluate()
        #    生成 PromotionExecutionReceipt（只建立进入执行阶段前的 receipt contract，不既接 PromotionGate /
        #    IndependentVerifier 原语、不创建真实 Finding、不持久化、不访问 store、不既接 EvidenceBinding、
        #    不提交 bounty、不触碰真实 Canary）。
        if self._promotion_execution_handoff_boundary is None:
            return self._block("no existing promotion execution handoff boundary wired")
        promotion_execution_receipt: PromotionExecutionReceipt = self._promotion_execution_handoff_boundary.evaluate(promotion_pipeline_execution_result)
        # 映射 PromotionExecutionReceipt.handoff_status（HANDOFF_READY）→ RECEIPT_READY。
        handoff_status = getattr(promotion_execution_receipt, "handoff_status", "")
        receipt_status = RECEIPT_READY if handoff_status == HANDOFF_READY else handoff_status
        return CanaryPromotionExecutionReceiptResult(
            receipt_status=receipt_status,
            promotion_execution_receipt=promotion_execution_receipt,
            reason=str(getattr(promotion_execution_receipt, "reason", "")),
        )

    @staticmethod
    def _block(reason: str) -> CanaryPromotionExecutionReceiptResult:
        """Fail-Closed：构造一个 BLOCK receipt 结果。"""
        return CanaryPromotionExecutionReceiptResult(
            receipt_status=RECEIPT_BLOCKED,
            promotion_execution_receipt=None,
            reason=reason,
        )
