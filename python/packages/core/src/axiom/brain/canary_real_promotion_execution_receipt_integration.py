# -*- coding: utf-8 -*-
"""
Canary Real Promotion Execution Receipt Integration 边界（Phase 11-D = Canary Real Promotion Execution Receipt Integration Contract）。

复用已有 RealPromotionExecutionExecutor（仅作为 dependency availability gate，不调用 execute()）：
RealPromotionExecutionResult → RealPromotionExecutionReceiptRequest → RealPromotionExecutionReceipt。

架构裁决（Architecture Ruling）：
  - RealPromotionExecutionResult != HumanAuthorizationDecision。
  - 已有 executor.execute() 输入契约为 authorization_decision.status == AUTHORIZATION_GRANTED，
    而 RealPromotionExecutionResult 字段为 candidate_id / execution_status / reason，不存在 status。
  - 因此本边界不既接 executor.execute() 输入契约、不触发真实执行；executor 仅作为 dependency availability gate。
  - 不修改 RealPromotionExecutionResult、不新增 status 字段、不制造 adapter mapping hack。

原则：
  - 复用已有 RealPromotionExecutionExecutor（不新建 execution engine / 不新建 receipt generator / 不新建 PromotionGate /
    不新建 IndependentVerifier / 不新建 Finding / 不新建 EvidenceStore / 不新建 bounty submission）。
  - receipt 只是真实执行调用前的回执连接契约（RealPromotionExecutionReceipt），不触发真实执行。

禁止：新建 execution engine / 新建 receipt generator / 新建 PromotionGate / 新建 IndependentVerifier / 新建 Finding /
新建 EvidenceStore / 新建 bounty submission / 绕过 RealPromotionExecutionExecutor.execute() 输入契约 /
进入 Bounty Submission / PromotionGate.promote() / IndependentVerifier.verify() / BountySubmissionPackage / live target。

禁止：requests/httpx/socket/urllib / filesystem / Finding() / FindingStore / submit_bounty /
PromotionGate / IndependentVerifier。

依赖方向（单向，禁止 Controller 直接 import canary_real_promotion_execution_receipt_integration）：
    Controller → RuntimeBoundary → CanaryRealPromotionExecutionReceiptAdapter → RealPromotionExecutionExecutor

Fail-Closed（create_receipt）：
  - request is None → BLOCK。
  - real_promotion_execution_result missing → BLOCK。
  - execution_status != PROMOTION_EXECUTION_READY → BLOCK。
  - executor unavailable（dependency availability gate）→ BLOCK。
ALLOW（RECEIPT_READY）：
  - valid RealPromotionExecutionResult（execution_status == PROMOTION_EXECUTION_READY）且 executor 可用 →
    直接生成 RealPromotionExecutionReceipt 回执连接契约（不既接 executor.execute()、不触发真实执行），
    映射 RECEIPT_READY。

禁止：import findings / FindingStore / PromotionGate / IndependentVerifier / EvidenceBinding；
调用 PromotionGate.promote() / check_promotable() / IndependentVerifier.verify() / executor.execute()；
创建真实 Finding；写入 EvidenceStore；调用 bounty API；触网；读 filesystem。
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

# 复用已有 RealPromotionExecutionExecutor 的状态常量。
from axiom.brain.canary_real_promotion_executor import (  # noqa: E402
    EXECUTION_ACCEPTED,
    EXECUTION_BLOCKED,
    RealPromotionExecutionExecutor,
    RealPromotionExecutionReceipt,
)
# 复用已有 Phase 11-C RealPromotionExecutionResult 的就绪状态常量。
from axiom.brain.canary_real_promotion_execution import (  # noqa: E402
    PROMOTION_EXECUTION_READY,
)

# 回执就绪状态常量。
RECEIPT_READY = "RECEIPT_READY"
RECEIPT_BLOCKED = "BLOCK"

# Fail-Closed 原因。
_MISSING_REQUEST_REASON = "missing canary real promotion execution receipt request"
_MISSING_RESULT_REASON = "missing canary real promotion execution result"
_NOT_READY_REASON = "real promotion execution not ready"
_UNAVAILABLE_REASON = "no existing real promotion execution executor wired"


@dataclass(frozen=True)
class CanaryRealPromotionExecutionReceiptRequest:
    """Canary real promotion execution receipt 回执请求（frozen，禁止外部修改）。"""

    real_promotion_execution_result: object


@dataclass(frozen=True)
class CanaryRealPromotionExecutionReceiptResult:
    """Canary real promotion execution receipt 回执结果（frozen，禁止外部修改）。"""

    receipt_status: str
    real_promotion_execution_receipt: object | None
    reason: str


class CanaryRealPromotionExecutionReceiptAdapter:
    """RealPromotionExecutionResult → RealPromotionExecutionReceipt 转换（复用已有 RealPromotionExecutionExecutor，仅作为 dependency availability gate）。

    __slots__ = ("_real_promotion_execution_executor",)：adapter 持有注入的 RealPromotionExecutionExecutor。

    架构约束：本边界不既接 executor.execute() 输入契约（execution 输入为 RealPromotionExecutionResult，
    非 HumanAuthorizationDecision）、不触发真实执行；executor 仅作为 dependency availability gate，
    证明后续真实执行边界存在。
    """

    __slots__ = ("_real_promotion_execution_executor",)

    def __init__(self, real_promotion_execution_executor: Any = None) -> None:
        # 复用已有 RealPromotionExecutionExecutor（duck typing；仅作为 dependency availability gate，不既接 execute()）。
        self._real_promotion_execution_executor = real_promotion_execution_executor

    def create_receipt(self, request: Any) -> CanaryRealPromotionExecutionReceiptResult:
        """CanaryRealPromotionExecutionReceiptRequest → CanaryRealPromotionExecutionReceiptResult（Fail-Closed）。

        - request is None → BLOCK。
        - real_promotion_execution_result missing → BLOCK。
        - execution_status != PROMOTION_EXECUTION_READY → BLOCK。
        - executor unavailable（dependency availability gate）→ BLOCK。
        ALLOW：valid RealPromotionExecutionResult（execution_status == PROMOTION_EXECUTION_READY）且 executor 可用 →
              直接生成 RealPromotionExecutionReceipt 回执连接契约（不既接 executor.execute()、不触发真实执行），
              映射 RECEIPT_READY。
        """
        # 1. request is None → BLOCK。
        if request is None:
            return self._block(_MISSING_REQUEST_REASON)
        # 2. real_promotion_execution_result missing → BLOCK。
        result = getattr(request, "real_promotion_execution_result", None)
        if result is None:
            return self._block(_MISSING_RESULT_REASON)
        # 3. execution_status != PROMOTION_EXECUTION_READY → BLOCK。
        if getattr(result, "execution_status", "") != PROMOTION_EXECUTION_READY:
            return self._block(f"{_NOT_READY_REASON}: {getattr(result, 'execution_status', '')}")
        # 4. executor unavailable（dependency availability gate）→ BLOCK。
        if self._real_promotion_execution_executor is None:
            return self._block(_UNAVAILABLE_REASON)
        # 5. valid：直接生成 RealPromotionExecutionReceipt 回执连接契约。
        #    注意：不既接 executor.execute() 输入契约、不触发真实执行（executor 仅作为 dependency availability gate）。
        receipt = RealPromotionExecutionReceipt(
            candidate_id=str(getattr(result, "candidate_id", "")),
            execution_status=EXECUTION_ACCEPTED,
            finding=None,
            reason="canary real promotion execution receipt contract built",
        )
        return CanaryRealPromotionExecutionReceiptResult(
            receipt_status=RECEIPT_READY,
            real_promotion_execution_receipt=receipt,
            reason=receipt.reason,
        )

    @staticmethod
    def _block(reason: str) -> CanaryRealPromotionExecutionReceiptResult:
        """Fail-Closed：构造一个 BLOCK 回执结果。"""
        return CanaryRealPromotionExecutionReceiptResult(
            receipt_status=RECEIPT_BLOCKED,
            real_promotion_execution_receipt=None,
            reason=reason,
        )
