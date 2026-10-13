# -*- coding: utf-8 -*-
"""
Canary Runtime Execution Receipt Integration 边界（Phase 11-I = Canary Runtime Execution Receipt Integration Contract）。

复用已有 CanaryRuntimeExecutionReceiptBoundary（Phase 11-I），连接：
    CanaryRuntimeExecutionResult -> CanaryRuntimeExecutionReceiptRequest -> CanaryRuntimeExecutionReceipt

原则：
  - 复用已有 CanaryRuntimeExecutionReceiptBoundary（不新建 receipt 引擎 / 新建 receipt 生成器 / 不新建 approval 机制）。
  - receipt 只是进入证据闭环前的凭证契约（receipt_status），不执行真实运行时执行。
  - 不复制 Phase 11-I CanaryRuntimeExecutionReceiptBoundary 的 Fail-Closed 判定；
    通过 duck typing 复用 CanaryRuntimeExecutionReceiptBoundary.evaluate（不新建 receipt 引擎）。

禁止：新建 receipt 引擎 / 新建 receipt 生成器 / 新建 approval 机制 / 绕过
CanaryRuntimeExecutionReceiptBoundary / 进入 Bounty Submission / PromotionGate.promote() /
IndependentVerifier.verify() / BountySubmissionPackage / live target / Real Canary Execution。

禁止：requests/httpx/socket/urllib / filesystem / Finding() / FindingStore / submit_bounty /
PromotionGate / IndependentVerifier / authorized_canary.json。

依赖方向（单向）：
    CanaryRuntimeExecutionReceiptIntegrationAdapter -> CanaryRuntimeExecutionReceiptBoundary
"""

from dataclasses import dataclass
from typing import Any

from axiom.brain.canary_runtime_execution_receipt import (  # noqa: F401
    RUNTIME_EXECUTION_RECEIPT_READY,
    CanaryRuntimeExecutionReceiptBoundary,
)

# 凭证就绪状态常量（映射 boundary.receipt_status → RECEIPT_READY）。
RUNTIME_EXECUTION_RECEIPT_READY_STATUS = RUNTIME_EXECUTION_RECEIPT_READY
RUNTIME_EXECUTION_RECEIPT_BLOCKED = "BLOCK"

# Fail-Closed 原因。
_MISSING_REQUEST_REASON = "missing canary runtime execution receipt request"
_MISSING_RESULT_REASON = "missing canary runtime execution result"
_NOT_READY_REASON = "canary runtime execution result not ready"
_UNAVAILABLE_REASON = "canary runtime execution receipt capability unavailable"

# 哨兵：区分「无参构造（缺省复用 CanaryRuntimeExecutionReceiptBoundary）」与「显式 None（禁用 → BLOCK）」。
_UNSET = object()


@dataclass(frozen=True)
class CanaryRuntimeExecutionReceiptRequest:
    """Canary 运行时执行回执请求（frozen，禁止外部修改）。"""

    runtime_execution_result: Any


@dataclass(frozen=True)
class CanaryRuntimeExecutionReceiptResult:
    """Canary 运行时执行回执结果（frozen，禁止外部修改）。"""

    receipt_status: str
    runtime_execution_receipt: Any | None
    reason: str


class CanaryRuntimeExecutionReceiptIntegrationAdapter:
    """
    CanaryRuntimeExecutionResult -> CanaryRuntimeExecutionReceipt 集成边界。

    复用 CanaryRuntimeExecutionReceiptBoundary.evaluate（duck typing）：
      - request is None → BLOCK
      - runtime_execution_result missing → BLOCK
      - runtime_execution_status invalid → BLOCK
      - receipt capability (boundary) is None → BLOCK
      - 其余 → RUNTIME_EXECUTION_RECEIPT_READY（复用 CanaryRuntimeExecutionReceiptBoundary.evaluate，不生成真实回执）
    """

    __slots__ = ("_canary_runtime_execution_receipt_boundary",)

    def __init__(self, canary_runtime_execution_receipt_boundary=_UNSET):
        # 缺省复用已有 CanaryRuntimeExecutionReceiptBoundary（Phase 11-I）：无参构造即具备回执集成能力；
        # 显式 None 才禁用（Fail-Closed BLOCK，见 test_05）。
        if canary_runtime_execution_receipt_boundary is _UNSET:
            self._canary_runtime_execution_receipt_boundary = CanaryRuntimeExecutionReceiptBoundary()
        else:
            self._canary_runtime_execution_receipt_boundary = canary_runtime_execution_receipt_boundary

    def create_receipt(self, request: Any) -> CanaryRuntimeExecutionReceiptResult:
        """CanaryRuntimeExecutionReceiptRequest -> CanaryRuntimeExecutionReceiptResult（Fail-Closed，复用边界）。

        - request is None → BLOCK。
        - runtime_execution_result missing → BLOCK。
        - runtime_execution_status invalid → BLOCK。
        - receipt capability unavailable → BLOCK。
        ALLOW：valid runtime execution result → 复用已有 CanaryRuntimeExecutionReceiptBoundary.evaluate()，
              映射 CanaryRuntimeExecutionReceipt.receipt_status → RUNTIME_EXECUTION_RECEIPT_READY。
        """
        # A. request missing → BLOCK。
        if request is None:
            return self._block(_MISSING_REQUEST_REASON)
        # B. runtime execution result missing → BLOCK。
        runtime_execution_result = getattr(request, "runtime_execution_result", None)
        if runtime_execution_result is None:
            return self._block(_MISSING_RESULT_REASON)
        # C. runtime execution status invalid → BLOCK。
        status = getattr(runtime_execution_result, "execution_status", "")
        if status != "RUNTIME_EXECUTION_READY":
            return self._block(f"{_NOT_READY_REASON}: {status}")
        # D. receipt capability unavailable → BLOCK。
        if self._canary_runtime_execution_receipt_boundary is None:
            return self._block(_UNAVAILABLE_REASON)
        # E. ALLOW：复用 CanaryRuntimeExecutionReceiptBoundary.evaluate（只建立凭证契约，不生成真实回执）。
        receipt = self._canary_runtime_execution_receipt_boundary.evaluate(runtime_execution_result)
        receipt_status = getattr(receipt, "receipt_status", "")
        return CanaryRuntimeExecutionReceiptResult(
            receipt_status=receipt_status,
            runtime_execution_receipt=receipt,
            reason=str(getattr(receipt, "reason", "")),
        )

    @staticmethod
    def _block(reason: str) -> CanaryRuntimeExecutionReceiptResult:
        """Fail-Closed：构造一个 BLOCK 回执结果。"""
        return CanaryRuntimeExecutionReceiptResult(
            receipt_status=RUNTIME_EXECUTION_RECEIPT_BLOCKED,
            runtime_execution_receipt=None,
            reason=reason,
        )
