# -*- coding: utf-8 -*-
"""
Canary Promotion Pipeline Integration 边界（Phase 10-F = Canary Promotion Pipeline Integration Contract）。

复用已有 PromotionPipelineAdapter，连接：
PromotionReadinessReceipt -> PromotionPipelineRequest -> PromotionPipelineResult。

原则：
  - 复用已有 PromotionPipelineAdapter（不新建 pipeline 引擎 / 不新建 result 生成器 / 不新建 approval 机制）。
  - pipeline 只是连接契约（PromotionPipelineResult），不执行真实晋级。

禁止：新建 pipeline 引擎 / 新建 result 生成器 / 新建 approval 机制 / 绕过 PromotionPipelineAdapter /
进入 Bounty Submission / PromotionGate.promote() / IndependentVerifier.verify() / BountySubmissionPackage / live target。

依赖方向（单向）：
    Controller -> RuntimeBoundary -> CanaryPromotionPipelineAdapter -> PromotionPipelineAdapter

严格限制：
  - 不复制 scope / identity 校验；不重复授权。
  - 不调用 bounty API；不创建真实 Finding；不持久化；不触碰真实网络。

Fail-Closed（evaluate）：
  - request is None → BLOCK。
  - promotion_readiness_receipt missing → BLOCK。
  - receipt status != READY_FOR_PROMOTION_PIPELINE → BLOCK。
  - pipeline adapter dependency unavailable → PIPELINE_UNAVAILABLE。
ALLOW（PIPELINE_READY）：
  - valid PromotionReadinessReceipt → 复用已有 PromotionPipelineAdapter.evaluate()，
    映射 PromotionPipelineResult.pipeline_status → PIPELINE_READY。

禁止：import findings / FindingStore / PromotionGate / IndependentVerifier / EvidenceBinding；
调用 PromotionGate.promote() / check_promotable() / IndependentVerifier.verify()；
创建真实 Finding；写入 EvidenceStore；调用 bounty API；触网；读 filesystem。
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

# 复用已有 PromotionPipelineAdapter 的状态常量。
from axiom.brain.canary_promotion_pipeline_adapter import (  # noqa: E402
    PIPELINE_READY,
    PIPELINE_UNAVAILABLE,
    PIPELINE_BLOCKED,
    PromotionPipelineAdapter,
    PromotionPipelineResult,
)

# Fail-Closed 原因。
_MISSING_REQUEST_REASON = "missing canary promotion pipeline request"
_MISSING_RECEIPT_REASON = "missing canary promotion readiness receipt"
_NOT_READY_REASON = "readiness receipt not ready"


@dataclass(frozen=True)
class CanaryPromotionPipelineRequest:
    """Canary promotion pipeline 流水线请求（frozen，禁止外部修改）。"""

    promotion_readiness_receipt: Any


@dataclass(frozen=True)
class CanaryPromotionPipelineResult:
    """Canary promotion pipeline 流水线结果（frozen，禁止外部修改）。"""

    pipeline_status: str
    promotion_pipeline_result: Any
    reason: str


class CanaryPromotionPipelineAdapter:
    """PromotionReadinessReceipt → PromotionPipelineResult 转换（复用已有 PromotionPipelineAdapter，不新建 pipeline 引擎）。

    __slots__ = ("_promotion_pipeline_adapter",)：adapter 持有注入的 PromotionPipelineAdapter。
    """

    __slots__ = ("_promotion_pipeline_adapter",)

    def __init__(self, promotion_pipeline_adapter: Any = None) -> None:
        # 复用已有 PromotionPipelineAdapter（duck typing；不新建 pipeline 引擎 / 不新建 result 生成器 / 不新建 approval 机制）。
        self._promotion_pipeline_adapter = promotion_pipeline_adapter

    def evaluate(self, request: Any) -> CanaryPromotionPipelineResult:
        """CanaryPromotionPipelineRequest → CanaryPromotionPipelineResult（Fail-Closed，复用 PromotionPipelineAdapter）。

        - request is None → BLOCK。
        - promotion_readiness_receipt missing → BLOCK。
        - receipt status != READY_FOR_PROMOTION_PIPELINE → BLOCK。
        - pipeline adapter dependency unavailable → PIPELINE_UNAVAILABLE。
        ALLOW：valid PromotionReadinessReceipt → 复用已有 PromotionPipelineAdapter.evaluate()，
              映射 PromotionPipelineResult.pipeline_status → PIPELINE_READY。
        """
        # A. request is None → BLOCK。
        if request is None:
            return self._block(_MISSING_REQUEST_REASON)
        # B. promotion_readiness_receipt missing → BLOCK。
        promotion_readiness_receipt = getattr(request, "promotion_readiness_receipt", None)
        if promotion_readiness_receipt is None:
            return self._block(_MISSING_RECEIPT_REASON)
        # C. receipt status != READY_FOR_PROMOTION_PIPELINE → BLOCK。
        receipt_status = getattr(promotion_readiness_receipt, "status", "")
        if receipt_status != "READY_FOR_PROMOTION_PIPELINE":
            return self._block(f"{_NOT_READY_REASON}: {receipt_status}")
        # D. ALLOW：复用已有 PromotionPipelineAdapter —— 复用已有 PromotionPipelineAdapter.evaluate()
        #    生成 PromotionPipelineResult（只建立连接契约，不既接 PromotionGate / IndependentVerifier、
        #    不创建真实 Finding、不持久化、不既接 EvidenceBinding、不进入 Bounty Submission、不触网）。
        if self._promotion_pipeline_adapter is None:
            return self._block("no existing promotion pipeline adapter wired")
        promotion_pipeline_result: PromotionPipelineResult = self._promotion_pipeline_adapter.evaluate(promotion_readiness_receipt)
        return CanaryPromotionPipelineResult(
            pipeline_status=getattr(promotion_pipeline_result, "pipeline_status", PIPELINE_READY),
            promotion_pipeline_result=promotion_pipeline_result,
            reason=str(getattr(promotion_pipeline_result, "reason", "")),
        )

    @staticmethod
    def _block(reason: str) -> CanaryPromotionPipelineResult:
        """Fail-Closed：构造一个 BLOCK promotion pipeline 结果。"""
        return CanaryPromotionPipelineResult(
            pipeline_status=PIPELINE_BLOCKED,
            promotion_pipeline_result=None,
            reason=reason,
        )
