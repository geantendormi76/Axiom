# -*- coding: utf-8 -*-
"""
Canary Promotion Pipeline Execution Integration 边界（Phase 10-G = Canary Promotion Pipeline Execution Integration Contract）。

复用已有 PromotionPipelineExecutionAdapter，连接：
PromotionPipelineResult → PromotionPipelineExecutionRequest → PromotionPipelineExecutionResult。

原则：
  - 复用已有 PromotionPipelineExecutionAdapter（不新建 execution 引擎 / 不新建 result 生成器 / 不新建 approval 机制）。
  - execution 只是受控执行调用边界（PromotionPipelineExecutionResult），不执行真实晋级。

禁止：新建 execution 引擎 / 新建 result 生成器 / 新建 approval 机制 / 绕过 PromotionPipelineExecutionAdapter /
进入 Bounty Submission / PromotionGate.promote() / IndependentVerifier.verify() / BountySubmissionPackage / live target。

依赖方向（单向）：
    Controller → RuntimeBoundary → CanaryPromotionPipelineExecutionAdapter → PromotionPipelineExecutionAdapter

严格限制：
  - 不复制 scope / identity 校验；不重复授权。
  - 不调用 bounty API；不创建真实 Finding；不持久化；不触碰真实网络。

Fail-Closed（execute）：
  - request is None → BLOCK。
  - promotion_pipeline_result missing → BLOCK。
  - pipeline_status != PIPELINE_READY → BLOCK。
  - execution adapter unavailable → BLOCK。
ALLOW（EXECUTION_ALLOWED）：
  - valid PromotionPipelineResult → 复用已有 PromotionPipelineExecutionAdapter.evaluate()，
    映射 PromotionPipelineExecutionResult.execution_status → EXECUTION_ALLOWED。

禁止：import findings / FindingStore / PromotionGate / IndependentVerifier / EvidenceBinding；
调用 PromotionGate.promote() / check_promotable() / IndependentVerifier.verify()；
创建真实 Finding；写入 EvidenceStore；调用 bounty API；触网；读 filesystem。
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

# 复用已有 PromotionPipelineExecutionAdapter 的状态常量。
from axiom.brain.canary_promotion_pipeline_execution import (  # noqa: E402
    EXECUTION_ALLOWED,
    EXECUTION_BLOCKED,
    PIPELINE_READY_STATUS,
    PromotionPipelineExecutionAdapter,
    PromotionPipelineExecutionResult,
)

# Fail-Closed 原因。
_MISSING_REQUEST_REASON = "missing canary promotion pipeline execution request"
_MISSING_RESULT_REASON = "missing canary promotion pipeline result"
_NOT_READY_REASON = "promotion pipeline not ready"


@dataclass(frozen=True)
class CanaryPromotionPipelineExecutionRequest:
    """Canary promotion pipeline execution 执行请求（frozen，禁止外部修改）。"""

    promotion_pipeline_result: Any


@dataclass(frozen=True)
class CanaryPromotionPipelineExecutionResult:
    """Canary promotion pipeline execution 执行结果（frozen，禁止外部修改）。"""

    execution_status: str
    promotion_pipeline_execution_result: Any
    reason: str


class CanaryPromotionPipelineExecutionAdapter:
    """PromotionPipelineResult → PromotionPipelineExecutionResult 转换（复用已有 PromotionPipelineExecutionAdapter，不新建 execution 引擎）。

    __slots__ = ("_promotion_pipeline_execution_adapter",)：adapter 持有注入的 PromotionPipelineExecutionAdapter。
    """

    __slots__ = ("_promotion_pipeline_execution_adapter",)

    def __init__(self, promotion_pipeline_execution_adapter: Any = None) -> None:
        # 复用已有 PromotionPipelineExecutionAdapter（duck typing；不新建 execution 引擎 / 不新建 result 生成器 / 不新建 approval 机制）。
        self._promotion_pipeline_execution_adapter = promotion_pipeline_execution_adapter

    def execute(self, request: Any) -> CanaryPromotionPipelineExecutionResult:
        """CanaryPromotionPipelineExecutionRequest → CanaryPromotionPipelineExecutionResult（Fail-Closed，复用 PromotionPipelineExecutionAdapter）。

        - request is None → BLOCK。
        - promotion_pipeline_result missing → BLOCK。
        - pipeline_status != PIPELINE_READY → BLOCK。
        - execution adapter unavailable → BLOCK。
        ALLOW：valid PromotionPipelineResult → 复用已有 PromotionPipelineExecutionAdapter.evaluate()，
              映射 PromotionPipelineExecutionResult.execution_status → EXECUTION_ALLOWED。
        """
        # A. request is None → BLOCK。
        if request is None:
            return self._block(_MISSING_REQUEST_REASON)
        # B. promotion_pipeline_result missing → BLOCK。
        promotion_pipeline_result = getattr(request, "promotion_pipeline_result", None)
        if promotion_pipeline_result is None:
            return self._block(_MISSING_RESULT_REASON)
        # C. pipeline_status != PIPELINE_READY → BLOCK。
        pipeline_status = getattr(promotion_pipeline_result, "pipeline_status", "")
        if pipeline_status != PIPELINE_READY_STATUS:
            return self._block(f"{_NOT_READY_REASON}: {pipeline_status}")
        # D. ALLOW：复用已有 PromotionPipelineExecutionAdapter —— 复用已有 PromotionPipelineExecutionAdapter.evaluate()
        #    生成 PromotionPipelineExecutionResult（只建立受控执行调用边界，不既接 PromotionGate / IndependentVerifier
        #    原语、不创建真实 Finding、不持久化、不访问 store、不既接 EvidenceBinding、不提交 bounty、不触碰真实 Canary）。
        if self._promotion_pipeline_execution_adapter is None:
            return self._block("no existing promotion pipeline execution adapter wired")
        promotion_pipeline_execution_result: PromotionPipelineExecutionResult = self._promotion_pipeline_execution_adapter.evaluate(promotion_pipeline_result)
        return CanaryPromotionPipelineExecutionResult(
            execution_status=getattr(promotion_pipeline_execution_result, "execution_status", EXECUTION_ALLOWED),
            promotion_pipeline_execution_result=promotion_pipeline_execution_result,
            reason=str(getattr(promotion_pipeline_execution_result, "reason", "")),
        )

    @staticmethod
    def _block(reason: str) -> CanaryPromotionPipelineExecutionResult:
        """Fail-Closed：构造一个 BLOCK promotion pipeline execution 结果。"""
        return CanaryPromotionPipelineExecutionResult(
            execution_status=EXECUTION_BLOCKED,
            promotion_pipeline_execution_result=None,
            reason=reason,
        )
