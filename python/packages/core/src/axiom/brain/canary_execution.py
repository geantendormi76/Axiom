# -*- coding: utf-8 -*-
"""
Canary Execution Adapter 边界（Phase 9-D = Real Canary Execution Contract）。

CanaryExecutionRequest -> CanaryExecutionAdapter.generate -> CanaryExecutionResult。

本阶段只建立 Execution Contract：只生成 CanaryExecutionResult，不进入真实 Canary 执行。

Authorization 已由上游完成（HumanAuthorizationDecision -> RealPromotionExecutionResult ->
CanaryAuthorizationReceipt -> CanaryExecutionPlan），本阶段不重复授权、不新增 authorization 字段、
不复制 scope / identity 校验。

依赖方向（单向）：
    Controller -> RuntimeBoundary -> CanaryExecutionAdapter

严格限制：
  - 不修改 Phase 9-B authorization / Phase 9-C execution preparation。
  - 不调用 bounty API；不创建 Finding；不提交 Evidence；不触碰真实网络。

Fail-Closed（generate）：
  - request is None → BLOCK。
  - request.execution_plan is None → BLOCK。
  - request.execution_mode empty → BLOCK。
  - execution_plan.preparation_status != PREPARATION_READY → BLOCK。
ALLOW（EXECUTION_READY）：
  - execution_plan valid + execution_mode present → 只生成 CanaryExecutionResult。

禁止：import findings / FindingStore / PromotionGate / IndependentVerifier / EvidenceBinding；
调用 PromotionGate.promote() / check_promotable() / IndependentVerifier.verify()；
创建真实 Finding；调用 bounty API；触网；读 filesystem。
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any


# 执行就绪状态。
EXECUTION_READY = "EXECUTION_READY"

# 未就绪 / 失败状态。
EXECUTION_BLOCKED = "BLOCK"

# 执行准备就绪状态常量（透传 execution_plan.preparation_status，来自 Phase 9-C）。
PREPARATION_READY_STATUS = "PREPARATION_READY"

# Fail-Closed 原因。
_MISSING_REQUEST_REASON = "missing canary execution request"
_MISSING_PLAN_REASON = "missing canary execution plan"
_MISSING_MODE_REASON = "missing canary execution mode"
_NOT_PREPARED_REASON = "canary execution plan not prepared"


@dataclass(frozen=True)
class CanaryExecutionRequest:
    """Canary 执行请求（frozen，禁止外部修改）。"""

    execution_plan: Any
    execution_mode: str


@dataclass(frozen=True)
class CanaryExecutionResult:
    """Canary 执行结果（frozen，禁止外部修改）。"""

    execution_status: str
    target_identity: str
    scope: str
    evidence_reference: str
    reason: str


class CanaryExecutionAdapter:
    """CanaryExecutionRequest -> CanaryExecutionResult 转换（只生成结果，不执行真实 Canary）。

    __slots__ = ()：adapter 为无状态转换，禁止实例化后新增属性。
    """

    __slots__ = ()

    def generate(self, request: Any) -> CanaryExecutionResult:
        """CanaryExecutionRequest -> CanaryExecutionResult（Fail-Closed）。

        - request is None → BLOCK。
        - request.execution_plan is None → BLOCK。
        - request.execution_mode empty → BLOCK。
        - execution_plan.preparation_status != PREPARATION_READY → BLOCK。
        ALLOW：execution_plan valid + execution_mode present → EXECUTION_READY（只生成结果）。
        """
        # A. request is None → BLOCK。
        if request is None:
            return self._block(_MISSING_REQUEST_REASON)
        # B. execution_plan is None → BLOCK。
        plan = getattr(request, "execution_plan", None)
        if plan is None:
            return self._block(_MISSING_PLAN_REASON)
        # C. execution_mode empty → BLOCK。
        mode = getattr(request, "execution_mode", "")
        if not mode:
            return self._block(_MISSING_MODE_REASON)
        # D. preparation_status != PREPARATION_READY → BLOCK。
        if getattr(plan, "preparation_status", "") != PREPARATION_READY_STATUS:
            return self._block(f"{_NOT_PREPARED_REASON}: {getattr(plan, 'preparation_status', '')}")
        # E. ALLOW：只生成执行结果（透传 target_identity / scope；evidence 由后续阶段绑定，本 adapter 不触证）。
        return CanaryExecutionResult(
            execution_status=EXECUTION_READY,
            target_identity=str(getattr(plan, "target_identity", "")),
            scope=str(getattr(plan, "scope", "")),
            evidence_reference="",
            reason="canary execution result prepared for existing authorized plan",
        )

    @staticmethod
    def _block(reason: str) -> CanaryExecutionResult:
        """Fail-Closed：构造一个 BLOCK 执行结果。"""
        return CanaryExecutionResult(
            execution_status=EXECUTION_BLOCKED,
            target_identity="",
            scope="",
            evidence_reference="",
            reason=reason,
        )
