# -*- coding: utf-8 -*-
"""
Canary Execution Plan Integration 边界（Phase 11-F = Canary Execution Plan Integration Contract）。

复用已有 CanaryExecutionPreparationBoundary，连接：
CanaryAuthorizationReceipt → CanaryExecutionPlanRequest → CanaryExecutionPlan。

本阶段定位：Execution Planning Contract（仅生成执行计划，不执行 Canary）。
本阶段不是：Real Canary Execution。

原则：
  - 复用已有 CanaryExecutionPreparationBoundary（不新建 execution planner / 不新建 runner / 不新建 scheduler / 不新建 network layer）。
  - execution plan 只是执行计划合同（CanaryExecutionPlan），不是 Real Canary Execution。

禁止：新建 execution planner / 新建 runner / 新建 scheduler / 新建 network layer / 绕过 CanaryExecutionPreparationBoundary /
进入 Real Canary Execution / browser execution / real payload execution / PromotionGate.promote() /
IndependentVerifier.verify() / BountySubmissionPackage / live target。

依赖方向（单向）：
    Controller → RuntimeBoundary → CanaryExecutionPlanAdapter → CanaryExecutionPreparationBoundary

严格限制：
  - 不复制 target_identity / scope / expiration 校验；不重复授权。
  - 不调用 bounty API；不创建真实 Finding；不持久化；不触碰真实网络；不读 authorized_canary.json；不执行 Canary。

Fail-Closed（create_plan）：
  - request is None → BLOCK。
  - canary_authorization_receipt missing → BLOCK。
  - authorization_status != CANARY_AUTHORIZATION_READY → BLOCK。
  - execution preparation boundary unavailable → BLOCK。
ALLOW（EXECUTION_PLAN_READY）：
  - valid CanaryAuthorizationReceipt → 复用已有 CanaryExecutionPreparationBoundary.evaluate()，
    映射 CanaryExecutionPlan.preparation_status（PREPARATION_READY）→ EXECUTION_PLAN_READY。

禁止：import findings / FindingStore / PromotionGate / IndependentVerifier / ExecutionRunner / Scheduler；
调用 PromotionGate.promote() / check_promotable() / IndependentVerifier.verify() / runner.execute()；
创建真实 Finding；写入 EvidenceStore；调用 bounty API；触网；读 filesystem；读 authorized_canary.json；执行 Canary。
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

# 复用已有 CanaryExecutionPreparationBoundary 的状态常量。
from axiom.brain.canary_execution_preparation import (  # noqa: E402
    CANARY_AUTHORIZATION_GRANTED_STATUS,
    PREPARATION_READY,
    CanaryExecutionPlan,
    CanaryExecutionPreparationBoundary,
)

# 执行计划就绪状态常量（映射 execution_plan.preparation_status → EXECUTION_PLAN_READY）。
EXECUTION_PLAN_READY = "EXECUTION_PLAN_READY"
EXECUTION_PLAN_BLOCKED = "BLOCK"

# Fail-Closed 原因。
_MISSING_REQUEST_REASON = "missing canary execution plan request"
_MISSING_RECEIPT_REASON = "missing canary authorization receipt"
_NOT_GRANTED_REASON = "canary authorization not granted"


@dataclass(frozen=True)
class CanaryExecutionPlanRequest:
    """Canary execution plan 请求（frozen，禁止外部修改）。"""

    canary_authorization_receipt: object


@dataclass(frozen=True)
class CanaryExecutionPlanResult:
    """Canary execution plan 结果（frozen，禁止外部修改）。"""

    plan_status: str
    canary_execution_plan: object | None
    reason: str


class CanaryExecutionPlanAdapter:
    """CanaryAuthorizationReceipt → CanaryExecutionPlan 生成（复用已有 CanaryExecutionPreparationBoundary，不新建 execution planner）。

    __slots__ = ("_execution_preparation_boundary",)：adapter 持有注入的 CanaryExecutionPreparationBoundary。
    """

    __slots__ = ("_execution_preparation_boundary",)

    def __init__(self, execution_preparation_boundary: Any = None) -> None:
        # 复用已有 CanaryExecutionPreparationBoundary（duck typing；不新建 execution planner / 不新建 runner / 不新建 scheduler / 不新建 network layer）。
        self._execution_preparation_boundary = execution_preparation_boundary

    def create_plan(self, request: Any) -> CanaryExecutionPlanResult:
        """CanaryExecutionPlanRequest → CanaryExecutionPlanResult（Fail-Closed，复用 CanaryExecutionPreparationBoundary）。

        - request is None → BLOCK。
        - canary_authorization_receipt missing → BLOCK。
        - authorization_status != CANARY_AUTHORIZATION_READY → BLOCK。
        - execution preparation boundary unavailable → BLOCK。
        ALLOW：valid CanaryAuthorizationReceipt → 复用已有 CanaryExecutionPreparationBoundary.evaluate()，
              映射 CanaryExecutionPlan.preparation_status → EXECUTION_PLAN_READY。
        """
        # 1. request is None → BLOCK。
        if request is None:
            return self._block(_MISSING_REQUEST_REASON)
        # 2. canary_authorization_receipt missing → BLOCK。
        receipt = getattr(request, "canary_authorization_receipt", None)
        if receipt is None:
            return self._block(_MISSING_RECEIPT_REASON)
        # 3. authorization_status != CANARY_AUTHORIZATION_READY → BLOCK。
        if getattr(receipt, "authorization_status", "") != CANARY_AUTHORIZATION_GRANTED_STATUS:
            return self._block(f"{_NOT_GRANTED_REASON}: {getattr(receipt, 'authorization_status', '')}")
        # 4. execution preparation boundary unavailable → BLOCK。
        if self._execution_preparation_boundary is None:
            return self._block("no existing execution preparation boundary wired")
        # 5. ALLOW：复用已有 CanaryExecutionPreparationBoundary —— 复用已有 CanaryExecutionPreparationBoundary.evaluate(receipt)
        #    生成 CanaryExecutionPlan（只生成执行计划，不执行 Canary / 不既接 PromotionGate / IndependentVerifier 原语、
        #    不创建真实 Finding、不持久化、不访问 store、不既接 EvidenceBinding、不提交 bounty、不触碰真实 Canary、
        #    不读 authorized canary 配置文件、不触网）。
        execution_plan: CanaryExecutionPlan = self._execution_preparation_boundary.evaluate(receipt)
        # 映射 CanaryExecutionPlan.preparation_status（PREPARATION_READY）→ EXECUTION_PLAN_READY。
        plan_status = getattr(execution_plan, "preparation_status", "")
        plan_status = EXECUTION_PLAN_READY if plan_status == PREPARATION_READY else plan_status
        return CanaryExecutionPlanResult(
            plan_status=plan_status,
            canary_execution_plan=execution_plan,
            reason=str(getattr(execution_plan, "reason", "")),
        )

    @staticmethod
    def _block(reason: str) -> CanaryExecutionPlanResult:
        """Fail-Closed：构造一个 BLOCK 执行计划结果。"""
        return CanaryExecutionPlanResult(
            plan_status=EXECUTION_PLAN_BLOCKED,
            canary_execution_plan=None,
            reason=reason,
        )
