# -*- coding: utf-8 -*-
"""
Canary Real Promotion Execution Integration 边界（Phase 11-C = Canary Real Promotion Execution Integration Contract）。

复用已有 RealPromotionExecutionAdapter，连接：
HumanAuthorizationDecision → RealPromotionExecutionRequest → RealPromotionExecutionResult。

原则：
  - 复用已有 RealPromotionExecutionAdapter（不新建 execution 引擎 / 不新建 PromotionGate / 不新建 verifier / 不新建 Finding）。
  - execution 只是真实晋级前的就绪连接契约（RealPromotionExecutionResult），不执行真实晋级。

禁止：新建 execution 引擎 / 新建 PromotionGate / 新建 verifier / 新建 Finding / 新建 EvidenceStore / 绕过 RealPromotionExecutionAdapter /
进入 Bounty Submission / PromotionGate.promote() / IndependentVerifier.verify() / BountySubmissionPackage / live target。

依赖方向（单向）：
    Controller → RuntimeBoundary → CanaryRealPromotionExecutionAdapter → RealPromotionExecutionAdapter

严格限制：
  - 不复制 scope / identity 校验；不重复授权。
  - 不调用 bounty API；不创建真实 Finding；不持久化；不触碰真实网络。

Fail-Closed（execute）：
  - request is None → BLOCK。
  - human_authorization_decision missing → BLOCK。
  - authorization status != AUTHORIZATION_GRANTED → BLOCK。
  - execution receipt missing（existing adapter 返回 BLOCK）→ BLOCK。
  - existing adapter unavailable → BLOCK。
ALLOW（REAL_PROMOTION_EXECUTION_READY）：
  - valid HumanAuthorizationDecision → 复用已有 RealPromotionExecutionAdapter.evaluate()，
    映射 RealPromotionExecutionResult.execution_status → REAL_PROMOTION_EXECUTION_READY。

禁止：import findings / FindingStore / PromotionGate / IndependentVerifier / EvidenceBinding；
调用 PromotionGate.promote() / check_promotable() / IndependentVerifier.verify()；
创建真实 Finding；写入 EvidenceStore；调用 bounty API；触网；读 filesystem。
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

# 复用已有 RealPromotionExecutionAdapter 的状态常量。
from axiom.brain.canary_real_promotion_execution import (  # noqa: E402
    AUTHORIZATION_GRANTED_STATUS,
    PROMOTION_EXECUTION_BLOCKED,
    PROMOTION_EXECUTION_READY,
    RealPromotionExecutionAdapter,
    RealPromotionExecutionResult,
)

# 真实晋级执行就绪状态常量（映射 result.execution_status → REAL_PROMOTION_EXECUTION_READY）。
REAL_PROMOTION_EXECUTION_READY = "REAL_PROMOTION_EXECUTION_READY"
REAL_PROMOTION_EXECUTION_BLOCKED = "BLOCK"

# Fail-Closed 原因。
_MISSING_REQUEST_REASON = "missing canary real promotion execution request"
_MISSING_AUTHORIZATION_REASON = "missing canary human authorization decision"
_NOT_GRANTED_REASON = "human authorization not granted"
_MISSING_RECEIPT_REASON = "missing real promotion execution receipt"


@dataclass(frozen=True)
class CanaryRealPromotionExecutionRequest:
    """Canary real promotion execution 执行请求（frozen，禁止外部修改）。"""

    human_authorization_decision: object


@dataclass(frozen=True)
class CanaryRealPromotionExecutionResult:
    """Canary real promotion execution 执行结果（frozen，禁止外部修改）。"""

    execution_status: str
    real_promotion_execution_result: object | None
    reason: str


class CanaryRealPromotionExecutionAdapter:
    """HumanAuthorizationDecision → RealPromotionExecutionResult 转换（复用已有 RealPromotionExecutionAdapter，不新建 execution 引擎）。

    __slots__ = ("_real_promotion_execution_adapter",)：adapter 持有注入的 RealPromotionExecutionAdapter。
    """

    __slots__ = ("_real_promotion_execution_adapter",)

    def __init__(self, real_promotion_execution_adapter: Any = None) -> None:
        # 复用已有 RealPromotionExecutionAdapter（duck typing；不新建 execution 引擎 / 不新建 PromotionGate / 不新建 verifier / 不新建 Finding）。
        self._real_promotion_execution_adapter = real_promotion_execution_adapter

    def execute(self, request: Any) -> CanaryRealPromotionExecutionResult:
        """CanaryRealPromotionExecutionRequest → CanaryRealPromotionExecutionResult（Fail-Closed，复用 RealPromotionExecutionAdapter）。

        - request is None → BLOCK。
        - human_authorization_decision missing → BLOCK。
        - authorization status != AUTHORIZATION_GRANTED → BLOCK。
        - execution receipt missing（existing adapter 返回 BLOCK）→ BLOCK。
        - existing adapter unavailable → BLOCK。
        ALLOW：valid HumanAuthorizationDecision → 复用已有 RealPromotionExecutionAdapter.evaluate()，
              映射 RealPromotionExecutionResult.execution_status → REAL_PROMOTION_EXECUTION_READY。
        """
        # A. request is None → BLOCK。
        if request is None:
            return self._block(_MISSING_REQUEST_REASON)
        # B. human_authorization_decision missing → BLOCK。
        decision = getattr(request, "human_authorization_decision", None)
        if decision is None:
            return self._block(_MISSING_AUTHORIZATION_REASON)
        # C. authorization status != AUTHORIZATION_GRANTED → BLOCK。
        if getattr(decision, "status", "") != AUTHORIZATION_GRANTED_STATUS:
            return self._block(f"{_NOT_GRANTED_REASON}: {getattr(decision, 'status', '')}")
        # D. ALLOW：复用已有 RealPromotionExecutionAdapter —— 复用已有 RealPromotionExecutionAdapter.evaluate(decision)
        #    生成 RealPromotionExecutionResult（只建立真实晋级前的就绪连接契约，不既接 PromotionGate /
        #    IndependentVerifier 原语、不创建真实 Finding、不持久化、不访问 store、不既接 EvidenceBinding、
        #    不提交 bounty、不触碰真实 Canary）。
        if self._real_promotion_execution_adapter is None:
            return self._block("no existing real promotion execution adapter wired")
        result: RealPromotionExecutionResult = self._real_promotion_execution_adapter.evaluate(decision)
        # execution receipt missing → BLOCK（existing adapter 返回 BLOCK，如 gate unavailable）。
        if getattr(result, "execution_status", "") != PROMOTION_EXECUTION_READY:
            return self._block(f"{_MISSING_RECEIPT_REASON}: {getattr(result, 'execution_status', '')}")
        # 映射 RealPromotionExecutionResult.execution_status（PROMOTION_EXECUTION_READY）→ REAL_PROMOTION_EXECUTION_READY。
        return CanaryRealPromotionExecutionResult(
            execution_status=REAL_PROMOTION_EXECUTION_READY,
            real_promotion_execution_result=result,
            reason=str(getattr(result, "reason", "")),
        )

    @staticmethod
    def _block(reason: str) -> CanaryRealPromotionExecutionResult:
        """Fail-Closed：构造一个 BLOCK 执行结果。"""
        return CanaryRealPromotionExecutionResult(
            execution_status=REAL_PROMOTION_EXECUTION_BLOCKED,
            real_promotion_execution_result=None,
            reason=reason,
        )
