# -*- coding: utf-8 -*-
"""
Canary Runtime Execution Integration 模块（Phase 11-H = Canary Runtime Execution Integration Contract）。

复用已有 CanaryRuntimeExecutionAdapter（Phase 9-E）：
CanaryExecutionResult -> CanaryRuntimeExecutionRequest -> CanaryRuntimeExecutionResult。

本阶段定位：Runtime Execution Contract（仅生成 CanaryRuntimeExecutionResult，不进入真实运行时执行）。
本阶段不是：Real Canary Runtime Execution。

原则：
  - 复用已有 CanaryRuntimeExecutionAdapter（不新建 runtime runner / 不新建 runner /
    不新建 scheduler / 不新建 network layer）。
  - 不复制 Phase 9-E CanaryRuntimeExecutionAdapter 的 Fail-Closed 判定；
    通过 duck typing 复用 CanaryRuntimeExecutionAdapter.execute（不新建 runner/scheduler/network）。
  - 不重新授权：Execution Contract 已在上游完成（Phase 11-G）；本阶段不重新授权、
    不新增 authorization 字段、不复制 scope/identity 校验。

依赖方向（单向）：
    CanaryRuntimeExecutionIntegrationAdapter -> CanaryRuntimeExecutionAdapter（Phase 9-E）

禁止：新建 runtime runner / 新建 runner / 新建 scheduler / 新建 network layer / 绕过
CanaryRuntimeExecutionAdapter / 进入真实运行时执行 / browser execution / real payload execution /
PromotionGate.promote() / IndependentVerifier.verify() / BountySubmissionPackage / live target。

禁止：requests/httpx/socket/urllib / filesystem / Finding() / FindingStore / submit_bounty /
PromotionGate / IndependentVerifier / authorized_canary.json。
"""

from dataclasses import dataclass
from typing import Any

from .canary_runtime_execution import (
    RUNTIME_EXECUTION_READY,
    EXECUTION_READY_STATUS,
    CanaryRuntimeExecutionAdapter,
    CanaryRuntimeExecutionRequest,
    CanaryRuntimeExecutionResult,
)

# ---------------------------------------------------------------------------
# 常量
# ---------------------------------------------------------------------------
RUNTIME_EXECUTION_READY_STATUS = RUNTIME_EXECUTION_READY
RUNTIME_EXECUTION_BLOCKED = "BLOCK"

_MISSING_REQUEST_REASON = "canary runtime execution request is None"
_MISSING_EXECUTION_RESULT_REASON = "canary runtime execution request.execution_result is None"
_NOT_EXECUTED_REASON = "canary execution result not ready"
_UNAVAILABLE_REASON = "canary runtime execution adapter unavailable"

# 哨兵：区分「无参构造（缺省复用 CanaryRuntimeExecutionAdapter）」与「显式 None（禁用 → BLOCK）」。
_UNSET = object()


# ---------------------------------------------------------------------------
# CanaryRuntimeExecutionIntegrationAdapter
# ---------------------------------------------------------------------------
class CanaryRuntimeExecutionIntegrationAdapter:
    """
    CanaryExecutionResult -> CanaryRuntimeExecutionResult 集成边界。

    复用 CanaryRuntimeExecutionAdapter.execute（duck typing）：
      - request is None → BLOCK
      - request.execution_result is None → BLOCK
      - execution_result.execution_status != EXECUTION_READY → BLOCK
      - canary_runtime_execution_adapter is None → BLOCK
      - 其余 → RUNTIME_EXECUTION_READY（复用 CanaryRuntimeExecutionAdapter.execute，不进入真实运行时执行）
    """

    __slots__ = ("_canary_runtime_execution_adapter",)

    def __init__(self, canary_runtime_execution_adapter=_UNSET):
        # 缺省复用已有 CanaryRuntimeExecutionAdapter（Phase 9-E）：无参构造即具备运行时执行集成能力；
        # 显式 None 才禁用（Fail-Closed BLOCK，见 test_05）。
        if canary_runtime_execution_adapter is _UNSET:
            self._canary_runtime_execution_adapter = CanaryRuntimeExecutionAdapter()
        else:
            self._canary_runtime_execution_adapter = canary_runtime_execution_adapter

    def execute(self, request: Any) -> CanaryRuntimeExecutionResult:
        # A. request missing → BLOCK
        if request is None:
            return self._block(_MISSING_REQUEST_REASON)
        # B. execution result missing → BLOCK
        execution_result = getattr(request, "execution_result", None)
        if execution_result is None:
            return self._block(_MISSING_EXECUTION_RESULT_REASON)
        # C. execution status invalid → BLOCK
        status = getattr(execution_result, "execution_status", getattr(execution_result, "status", ""))
        if status != EXECUTION_READY_STATUS:
            return self._block(f"{_NOT_EXECUTED_REASON}: {status}")
        # D. runtime execution adapter unavailable → BLOCK
        if self._canary_runtime_execution_adapter is None:
            return self._block(_UNAVAILABLE_REASON)
        # E. ALLOW：复用 CanaryRuntimeExecutionAdapter.execute（不进入真实运行时执行；
        #    不写入 EvidenceStore / 不触网 / 不读 filesystem）。
        existing = self._canary_runtime_execution_adapter.execute(request)
        if getattr(existing, "execution_status", "") != RUNTIME_EXECUTION_READY:
            return self._block(getattr(existing, "reason", _UNAVAILABLE_REASON))
        return CanaryRuntimeExecutionResult(
            execution_status=RUNTIME_EXECUTION_READY_STATUS,
            target_identity=str(getattr(existing, "target_identity", "")),
            scope=str(getattr(existing, "scope", "")),
            runtime_reference="canary-runtime-execution-result",
            reason="canary runtime execution result prepared for existing authorized execution",
        )

    @staticmethod
    def _block(reason: str) -> CanaryRuntimeExecutionResult:
        return CanaryRuntimeExecutionResult(
            execution_status=RUNTIME_EXECUTION_BLOCKED,
            target_identity="",
            scope="",
            runtime_reference="",
            reason=reason,
        )
