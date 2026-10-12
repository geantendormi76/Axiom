# -*- coding: utf-8 -*-
"""
Canary Execution Integration 模块（Phase 11-G = Canary Execution Integration Contract）。

复用已有 CanaryExecutionBoundary / CanaryExecutionAdapter（Phase 9-D）：
CanaryExecutionPlan → CanaryExecutionRequest → CanaryExecutionResult。

本阶段定位：Execution Contract（仅生成 CanaryExecutionResult，不执行 Canary）。
本阶段不是：Real Canary Execution。

原则：
  - 复用已有 CanaryExecutionAdapter（不新建 execution planner / 不新建 runner /
    不新建 scheduler / 不新建 network layer）。
  - 不复制 Phase 9-D CanaryExecutionAdapter 的 Fail-Closed 判定；
    通过 duck typing 复用 CanaryExecutionAdapter.generate（不新建 planner/runner/scheduler/network）。
  - 不重新授权：Execution Planning 已在上游完成（Phase 11-F）；本阶段不重新授权、
    不新增 authorization 字段、不复制 scope/identity 校验。

依赖方向（单向）：
    CanaryExecutionIntegrationAdapter → CanaryExecutionAdapter（Phase 9-D）

禁止：新建 execution planner / 新建 runner / 新建 scheduler / 新建 network layer / 绕过
CanaryExecutionAdapter / 进入 Real Canary Execution / browser execution / real payload execution /
PromotionGate.promote() / IndependentVerifier.verify() / BountySubmissionPackage / live target。

禁止：requests/httpx/socket/urllib / filesystem / Finding() / FindingStore / submit_bounty /
PromotionGate / IndependentVerifier / authorized_canary.json。
"""

from dataclasses import dataclass
from typing import Any

from .canary_execution import (
    EXECUTION_READY,
    PREPARATION_READY_STATUS,
    CanaryExecutionAdapter,
    CanaryExecutionRequest as _ExecutionRequest,
)

# ---------------------------------------------------------------------------
# 常量
# ---------------------------------------------------------------------------
EXECUTION_READY_STATUS = EXECUTION_READY
EXECUTION_BLOCKED = "BLOCK"

_CANARY_EXECUTION_MODE = "canary"

_MISSING_REQUEST_REASON = "canary execution request is None"
_MISSING_PLAN_REASON = "canary execution request.canary_execution_plan is None"
_NOT_PREPARED_REASON = "canary execution plan preparation not ready"
_UNAVAILABLE_REASON = "canary execution adapter unavailable"

# 哨兵：区分「无参构造（缺省复用 CanaryExecutionAdapter）」与「显式 None（禁用 → BLOCK）」。
_UNSET = object()


# ---------------------------------------------------------------------------
# 不可变数据合同
# ---------------------------------------------------------------------------
@dataclass(frozen=True)
class CanaryExecutionRequest:
    """canary execution 集成请求合同：携带上游执行计划（Phase 11-F 产物）。"""
    canary_execution_plan: Any


@dataclass(frozen=True)
class CanaryExecutionResult:
    """canary execution 集成结果合同：仅建立 Execution Contract，不执行真实 Canary。"""
    execution_status: str
    execution_result_ref: str
    reason: str


# ---------------------------------------------------------------------------
# CanaryExecutionIntegrationAdapter
# ---------------------------------------------------------------------------
class CanaryExecutionIntegrationAdapter:
    """
    CanaryExecutionPlan → CanaryExecutionResult 集成边界。

    复用 CanaryExecutionAdapter.generate（duck typing）：
      - request is None → BLOCK
      - request.canary_execution_plan is None → BLOCK
      - plan.preparation_status != PREPARATION_READY → BLOCK
      - canary_execution_adapter is None → BLOCK
      - 其余 → EXECUTION_READY（复用 CanaryExecutionAdapter.generate，不执行真实 Canary）
    """

    __slots__ = ("_canary_execution_adapter",)

    def __init__(self, canary_execution_adapter=_UNSET):
        # 缺省复用已有 CanaryExecutionAdapter（Phase 9-D）：无参构造即具备执行集成能力；
        # 显式 None 才禁用（Fail-Closed BLOCK，见 test_05）。
        if canary_execution_adapter is _UNSET:
            self._canary_execution_adapter = CanaryExecutionAdapter()
        else:
            self._canary_execution_adapter = canary_execution_adapter

    def execute(self, request: Any) -> CanaryExecutionResult:
        # A. request missing → BLOCK
        if request is None:
            return self._block(_MISSING_REQUEST_REASON)
        # B. execution plan missing → BLOCK
        plan = getattr(request, "canary_execution_plan", None)
        if plan is None:
            return self._block(_MISSING_PLAN_REASON)
        # C. execution plan not prepared → BLOCK
        if getattr(plan, "preparation_status", "") != PREPARATION_READY_STATUS:
            return self._block(f"{_NOT_PREPARED_REASON}: {getattr(plan, 'preparation_status', '')}")
        # D. execution adapter unavailable → BLOCK
        if self._canary_execution_adapter is None:
            return self._block(_UNAVAILABLE_REASON)
        # E. ALLOW：复用 CanaryExecutionAdapter.generate（不执行真实 Canary）
        existing = self._canary_execution_adapter.generate(
            _ExecutionRequest(execution_plan=plan, execution_mode=_CANARY_EXECUTION_MODE)
        )
        if getattr(existing, "execution_status", "") != EXECUTION_READY:
            return self._block(getattr(existing, "reason", _UNAVAILABLE_REASON))
        return CanaryExecutionResult(
            execution_status=EXECUTION_READY_STATUS,
            execution_result_ref="canary-execution-result",
            reason="canary execution result prepared for existing authorized plan",
        )

    @staticmethod
    def _block(reason: str) -> CanaryExecutionResult:
        return CanaryExecutionResult(
            execution_status=EXECUTION_BLOCKED,
            execution_result_ref="",
            reason=reason,
        )
