# -*- coding: utf-8 -*-
"""
Canary Runtime Result Capture 边界（Phase 9-F = Canary Runtime Result Capture Contract）。

CanaryRuntimeExecutionResult -> CanaryRuntimeEvidenceCaptureBoundary.capture -> CanaryRuntimeEvidenceRecord。

本阶段只建立 Evidence Capture Contract：只生成 CanaryRuntimeEvidenceRecord，不访问真实目标。

禁止：真实目标访问 / requests-httpx / socket / filesystem / Finding() / FindingStore /
EvidenceStore.write() / bounty submit / Real Canary。

依赖方向（单向）：
    Controller -> RuntimeBoundary -> CanaryRuntimeEvidenceCaptureBoundary

严格限制：
  - 不复制 scope / identity 校验；不重复授权。
  - 不调用 bounty API；不创建 Finding；不写入 EvidenceStore；不触碰真实网络。

Fail-Closed（capture）：
  - request is None → BLOCK。
  - runtime_execution_result is None → BLOCK。
  - runtime_execution_result.status != RUNTIME_EXECUTION_READY → BLOCK。
  - evidence_reference missing → BLOCK。
ALLOW（EVIDENCE_CAPTURE_READY）：
  - valid runtime_execution_result + evidence_reference present → 只生成 CanaryRuntimeEvidenceRecord。

禁止：import findings / FindingStore / PromotionGate / IndependentVerifier / EvidenceBinding；
调用 PromotionGate.promote() / check_promotable() / IndependentVerifier.verify()；
创建真实 Finding；写入 EvidenceStore；调用 bounty API；触网；读 filesystem。
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any


# 证据捕获就绪状态。
EVIDENCE_CAPTURE_READY = "EVIDENCE_CAPTURE_READY"

# 未就绪 / 失败状态。
EVIDENCE_CAPTURE_BLOCKED = "BLOCK"

# 运行时执行就绪状态常量（透传 runtime_execution_result.execution_status，来自 Phase 9-E）。
RUNTIME_EXECUTION_READY_STATUS = "RUNTIME_EXECUTION_READY"

# Fail-Closed 原因。
_MISSING_REQUEST_REASON = "missing canary runtime evidence request"
_MISSING_RUNTIME_RESULT_REASON = "missing canary runtime execution result"
_NOT_READY_REASON = "canary runtime execution result not ready"
_MISSING_EVIDENCE_REF_REASON = "missing canary evidence reference"


@dataclass(frozen=True)
class CanaryRuntimeEvidenceRequest:
    """Canary 运行时证据捕获请求（frozen，禁止外部修改）。"""

    runtime_execution_result: Any
    captured_at: str
    evidence_reference: str


@dataclass(frozen=True)
class CanaryRuntimeEvidenceRecord:
    """Canary 运行时证据捕获记录（frozen，禁止外部修改）。"""

    target_identity: str
    scope: str
    runtime_status: str
    evidence_reference: str
    capture_status: str
    reason: str


class CanaryRuntimeEvidenceCaptureBoundary:
    """CanaryRuntimeExecutionResult -> CanaryRuntimeEvidenceRecord 转换（只生成记录，不访问真实目标）。

    __slots__ = ()：boundary 为无状态转换，禁止实例化后新增属性。
    """

    __slots__ = ()

    def capture(self, request: Any) -> CanaryRuntimeEvidenceRecord:
        """CanaryRuntimeEvidenceRequest -> CanaryRuntimeEvidenceRecord（Fail-Closed）。

        - request is None → BLOCK。
        - runtime_execution_result is None → BLOCK。
        - runtime_execution_result.status != RUNTIME_EXECUTION_READY → BLOCK。
        - evidence_reference missing → BLOCK。
        ALLOW：valid runtime_execution_result + evidence_reference present → EVIDENCE_CAPTURE_READY（只生成记录）。
        """
        # A. request is None → BLOCK。
        if request is None:
            return self._block(_MISSING_REQUEST_REASON)
        # B. runtime_execution_result is None → BLOCK。
        runtime_execution_result = getattr(request, "runtime_execution_result", None)
        if runtime_execution_result is None:
            return self._block(_MISSING_RUNTIME_RESULT_REASON)
        # C. runtime_execution_result.status != RUNTIME_EXECUTION_READY → BLOCK。
        status = getattr(runtime_execution_result, "execution_status", getattr(runtime_execution_result, "status", ""))
        if status != RUNTIME_EXECUTION_READY_STATUS:
            return self._block(f"{_NOT_READY_REASON}: {status}")
        # D. evidence_reference missing → BLOCK。
        evidence_reference = getattr(request, "evidence_reference", "")
        if not evidence_reference:
            return self._block(_MISSING_EVIDENCE_REF_REASON)
        # E. ALLOW：只生成证据捕获记录（透传 target_identity / scope / runtime_status；
        #    不写入 EvidenceStore / 不触网 / 不读 filesystem / 不创建真实 Finding）。
        return CanaryRuntimeEvidenceRecord(
            target_identity=str(getattr(runtime_execution_result, "target_identity", "")),
            scope=str(getattr(runtime_execution_result, "scope", "")),
            runtime_status=str(status),
            evidence_reference=str(evidence_reference),
            capture_status=EVIDENCE_CAPTURE_READY,
            reason="canary runtime evidence captured for existing authorized runtime execution",
        )

    @staticmethod
    def _block(reason: str) -> CanaryRuntimeEvidenceRecord:
        """Fail-Closed：构造一个 BLOCK 证据捕获记录。"""
        return CanaryRuntimeEvidenceRecord(
            target_identity="",
            scope="",
            runtime_status="",
            evidence_reference="",
            capture_status=EVIDENCE_CAPTURE_BLOCKED,
            reason=reason,
        )
