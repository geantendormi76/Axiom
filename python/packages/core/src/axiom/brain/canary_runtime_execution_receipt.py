# -*- coding: utf-8 -*-
"""
Canary Runtime Execution Receipt 边界（Phase 11-I = Canary Runtime Execution Receipt Integration Contract）。

连接：
    CanaryRuntimeExecutionResult -> CanaryRuntimeExecutionReceipt

本阶段建立 Receipt 凭证契约：只生成 CanaryRuntimeExecutionReceipt（执行结果回执），
不进入真实运行时执行、不写入 EvidenceStore、不触网、不读 filesystem。

原则：
  - 复用已有 CanaryRuntimeExecutionResult（Phase 9-E）；不新建 receipt 引擎 / receipt 生成器。
  - receipt 只是进入证据闭环前的凭证契约（receipt_status），不执行真实晋级 / 不创建 Finding。
  - 不重新判定 execution_status（只读 pulling result.execution_status，不修改 source）。

禁止：新建 receipt 引擎 / receipt 生成器 / approval 机制 / 绕过本边界 /
进入 Bounty Submission / PromotionGate.promote() / IndependentVerifier.verify() /
BountySubmissionPackage / live target / Real Canary Execution。

禁止：requests/httpx/socket/urllib / filesystem / Finding() / FindingStore / submit_bounty /
PromotionGate / IndependentVerifier / authorized_canary.json。

依赖方向（单向）：
    CanaryRuntimeExecutionReceiptIntegrationAdapter -> CanaryRuntimeExecutionReceiptBoundary
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from axiom.brain.canary_runtime_execution import (  # noqa: F401
    RUNTIME_EXECUTION_READY,
    CanaryRuntimeExecutionResult,
)

# 回执就绪状态常量。
RUNTIME_EXECUTION_RECEIPT_READY = "RUNTIME_EXECUTION_RECEIPT_READY"

# 未就绪 / 失败状态。
RUNTIME_EXECUTION_RECEIPT_BLOCKED = "BLOCK"

# Fail-Closed 原因。
_MISSING_RESULT_REASON = "missing canary runtime execution result"
_NOT_READY_REASON = "canary runtime execution result not ready"


@dataclass(frozen=True)
class CanaryRuntimeExecutionReceipt:
    """Canary 运行时执行回执（frozen，禁止外部修改）。

    receipt_status ∈ {"BLOCK", "RUNTIME_EXECUTION_RECEIPT_READY"}。
    """

    receipt_id: str
    runtime_reference: str
    target_identity: str
    scope: str
    receipt_status: str = ""  # "BLOCK" | "RUNTIME_EXECUTION_RECEIPT_READY"
    reason: str = ""


class CanaryRuntimeExecutionReceiptBoundary:
    """CanaryRuntimeExecutionResult -> CanaryRuntimeExecutionReceipt 装配（不生成真实回执、不持久化）。

    只读 pulling result 字段；不修改 source；不重新判定 execution_status。
    """

    __slots__ = ()

    def evaluate(self, runtime_execution_result: Any) -> CanaryRuntimeExecutionReceipt:
        """将 CanaryRuntimeExecutionResult 装配为 CanaryRuntimeExecutionReceipt（Fail-Closed）。

        - runtime_execution_result is None → BLOCK。
        - execution_status != RUNTIME_EXECUTION_READY → BLOCK。
        ALLOW：valid runtime execution result → RUNTIME_EXECUTION_RECEIPT_READY（只建立凭证契约）。
        """
        # A. runtime execution result missing → BLOCK。
        if runtime_execution_result is None:
            return self._block(_MISSING_RESULT_REASON)
        # B. runtime execution status invalid → BLOCK。
        status = getattr(runtime_execution_result, "execution_status", "")
        if status != RUNTIME_EXECUTION_READY:
            return self._block(f"{_NOT_READY_REASON}: {status}")
        # C. ALLOW：只建立回执凭证契约（不写入 EvidenceStore / 不触网 / 不读 filesystem）。
        return CanaryRuntimeExecutionReceipt(
            receipt_id=self._receipt_id(runtime_execution_result),
            runtime_reference=str(getattr(runtime_execution_result, "runtime_reference", "")),
            target_identity=str(getattr(runtime_execution_result, "target_identity", "")),
            scope=str(getattr(runtime_execution_result, "scope", "")),
            receipt_status=RUNTIME_EXECUTION_RECEIPT_READY,
            reason="canary runtime execution receipt prepared for existing authorized execution",
        )

    # ------------------------------------------------------------------
    # 内部辅助（只读 pulling，不修改 source）
    # ------------------------------------------------------------------
    @staticmethod
    def _receipt_id(result: Any) -> str:
        """receipt_id：由 runtime_reference 确定性派生（纯内存，不触网 / 不读 filesystem）。"""
        return f"canary-runtime-execution-receipt-{getattr(result, 'runtime_reference', '')}"

    @staticmethod
    def _block(reason: str) -> CanaryRuntimeExecutionReceipt:
        """Fail-Closed：构造一个 BLOCK 运行时执行回执。"""
        return CanaryRuntimeExecutionReceipt(
            receipt_id="",
            runtime_reference="",
            target_identity="",
            scope="",
            receipt_status=RUNTIME_EXECUTION_RECEIPT_BLOCKED,
            reason=reason,
        )
