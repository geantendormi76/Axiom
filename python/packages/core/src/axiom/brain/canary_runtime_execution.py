# -*- coding: utf-8 -*-
"""
Real Canary Runtime Adapter 边界（Phase 9-E = Real Canary Runtime Adapter Contract）。

CanaryExecutionResult -> CanaryRuntimeExecutionAdapter.execute -> CanaryRuntimeExecutionResult。

本阶段只建立 Runtime Contract：只生成 CanaryRuntimeExecutionResult，不进入真实 Canary 执行。

禁止：network / filesystem / requests-httpx / socket / Finding / EvidenceStore write /
bounty submit / PromotionGate / IndependentVerifier。

依赖方向（单向）：
    Controller -> RuntimeBoundary -> CanaryRuntimeExecutionAdapter

严格限制：
  - 不复制 scope / identity 校验；不重复授权。
  - 不调用 bounty API；不创建 Finding；不提交 Evidence；不触碰真实网络。

Fail-Closed（execute）：
  - request is None → BLOCK。
  - execution_result is None → BLOCK。
  - execution_result.status != EXECUTION_READY → BLOCK。
  - runtime_mode missing → BLOCK。
ALLOW（RUNTIME_EXECUTION_READY）：
  - valid execution_result + runtime_mode present → 只生成 CanaryRuntimeExecutionResult。

禁止：import findings / FindingStore / PromotionGate / IndependentVerifier / EvidenceBinding；
调用 PromotionGate.promote() / check_promotable() / IndependentVerifier.verify()；
创建真实 Finding；写入 EvidenceStore；调用 bounty API；触网；读 filesystem。
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any


# 运行时执行就绪状态。
RUNTIME_EXECUTION_READY = "RUNTIME_EXECUTION_READY"

# 未就绪 / 失败状态。
RUNTIME_EXECUTION_BLOCKED = "BLOCK"

# 执行就绪状态常量（透传 execution_result.execution_status，来自 Phase 9-D）。
EXECUTION_READY_STATUS = "EXECUTION_READY"

# Fail-Closed 原因。
_MISSING_REQUEST_REASON = "missing canary runtime execution request"
_MISSING_EXECUTION_RESULT_REASON = "missing canary execution result"
_NOT_EXECUTED_REASON = "canary execution result not ready"
_MISSING_RUNTIME_MODE_REASON = "missing canary runtime mode"


@dataclass(frozen=True)
class CanaryRuntimeExecutionRequest:
    """Canary 运行时执行请求（frozen，禁止外部修改）。"""

    execution_result: Any
    runtime_mode: str


@dataclass(frozen=True)
class CanaryRuntimeExecutionResult:
    """Canary 运行时执行结果（frozen，禁止外部修改）。"""

    execution_status: str
    target_identity: str
    scope: str
    runtime_reference: str
    reason: str


class CanaryRuntimeExecutionAdapter:
    """CanaryExecutionResult -> CanaryRuntimeExecutionResult 转换（只生成结果，不执行真实 Canary）。

    __slots__ = ()：adapter 为无状态转换，禁止实例化后新增属性。
    """

    __slots__ = ()

    def execute(self, request: Any) -> CanaryRuntimeExecutionResult:
        """CanaryRuntimeExecutionRequest -> CanaryRuntimeExecutionResult（Fail-Closed）。

        - request is None → BLOCK。
        - execution_result is None → BLOCK。
        - execution_result.status != EXECUTION_READY → BLOCK。
        - runtime_mode missing → BLOCK。
        ALLOW：valid execution_result + runtime_mode present → RUNTIME_EXECUTION_READY（只生成结果）。
        """
        # A. request is None → BLOCK。
        if request is None:
            return self._block(_MISSING_REQUEST_REASON)
        # B. execution_result is None → BLOCK。
        execution_result = getattr(request, "execution_result", None)
        if execution_result is None:
            return self._block(_MISSING_EXECUTION_RESULT_REASON)
        # C. execution_result.status != EXECUTION_READY → BLOCK。
        status = getattr(execution_result, "execution_status", getattr(execution_result, "status", ""))
        if status != EXECUTION_READY_STATUS:
            return self._block(f"{_NOT_EXECUTED_REASON}: {status}")
        # D. runtime_mode missing → BLOCK。
        runtime_mode = getattr(request, "runtime_mode", "")
        if not runtime_mode:
            return self._block(_MISSING_RUNTIME_MODE_REASON)
        # E. ALLOW：只生成运行时执行结果（透传 target_identity / scope；runtime_reference 由后续阶段填充，
        #    本 adapter 不写入 EvidenceStore / 不触网 / 不读 filesystem）。
        return CanaryRuntimeExecutionResult(
            execution_status=RUNTIME_EXECUTION_READY,
            target_identity=str(getattr(execution_result, "target_identity", "")),
            scope=str(getattr(execution_result, "scope", "")),
            runtime_reference="",
            reason="canary runtime execution result prepared for existing authorized execution",
        )

    @staticmethod
    def _block(reason: str) -> CanaryRuntimeExecutionResult:
        """Fail-Closed：构造一个 BLOCK 运行时执行结果。"""
        return CanaryRuntimeExecutionResult(
            execution_status=RUNTIME_EXECUTION_BLOCKED,
            target_identity="",
            scope="",
            runtime_reference="",
            reason=reason,
        )
