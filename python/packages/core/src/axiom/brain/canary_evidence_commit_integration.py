# -*- coding: utf-8 -*-
"""
Canary Evidence Commit Integration 边界（Phase 10-A = Canary Evidence Commit Integration Contract）。

复用已有 EvidenceCommitBoundary，连接：
CanaryRuntimeEvidenceRecord -> EvidenceCommitRequest -> EvidenceCommitRef。

原则：
  - 复用已有 EvidenceCommitBoundary（不新增 EvidenceStore / 不新增 Evidence Kernel）。
  - 只连接已有 EvidenceCommitBoundary（不创建新 commit 机制）。
  - 不调用真实 EvidenceStore.write()。

禁止：新增 EvidenceStore / 新增 Evidence Kernel / 创建 Finding / 提交 bounty / 真实目标执行。

依赖方向（单向）：
    Controller -> RuntimeBoundary -> CanaryEvidenceCommitAdapter -> EvidenceCommitBoundary

严格限制：
  - 不复制 scope / identity 校验；不重复授权。
  - 不调用 bounty API；不创建 Finding；不写入 EvidenceStore；不触碰真实网络。

Fail-Closed（commit）：
  - request is None → BLOCK。
  - runtime_evidence_record is None → BLOCK。
  - capture_status != EVIDENCE_CAPTURE_READY → BLOCK。
  - evidence_reference missing → BLOCK。
ALLOW（EVIDENCE_COMMIT_READY）：
  - valid CanaryRuntimeEvidenceRecord → 装配 EvidenceCommitRequest 并委托已有 EvidenceCommitBoundary.commit()，
    映射 EvidenceCommitRef.status → EVIDENCE_COMMIT_READY。

禁止：import findings / FindingStore / PromotionGate / IndependentVerifier / EvidenceBinding；
调用 PromotionGate.promote() / check_promotable() / IndependentVerifier.verify()；
创建真实 Finding；写入 EvidenceStore；调用 bounty API；触网；读 filesystem。
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

# 复用已有 EvidenceCommitBoundary 的状态常量。
from axiom.brain.canary_evidence_commit import (  # noqa: E402
    COMMIT_READY,
    EvidenceCommitBoundary,
    EvidenceCommitRequest,
    EvidenceCommitRef,
)

# 证据 commit 就绪状态。
EVIDENCE_COMMIT_READY = "EVIDENCE_COMMIT_READY"

# 未就绪 / 失败状态。
EVIDENCE_COMMIT_BLOCKED = "BLOCK"

# 证据捕获就绪状态常量（透传 runtime_evidence_record.capture_status，来自 Phase 9-F）。
EVIDENCE_CAPTURE_READY_STATUS = "EVIDENCE_CAPTURE_READY"

# Fail-Closed 原因。
_MISSING_REQUEST_REASON = "missing canary evidence commit request"
_MISSING_RUNTIME_EVIDENCE_REASON = "missing canary runtime evidence record"
_NOT_CAPTURED_REASON = "canary runtime evidence not captured"
_MISSING_EVIDENCE_REF_REASON = "missing canary evidence reference"


@dataclass(frozen=True)
class CanaryEvidenceCommitRequest:
    """Canary 证据 commit 请求（frozen，禁止外部修改）。"""

    runtime_evidence_record: Any


@dataclass(frozen=True)
class CanaryEvidenceCommitResult:
    """Canary 证据 commit 结果（frozen，禁止外部修改）。"""

    commit_status: str
    evidence_commit_ref: Any
    reason: str


class CanaryEvidenceCommitAdapter:
    """CanaryRuntimeEvidenceRecord -> EvidenceCommitRef 转换（复用已有 EvidenceCommitBoundary，不创建新 commit 机制）。

    __slots__ = ()：adapter 为无状态转换，禁止实例化后新增属性。
    """

    __slots__ = ("_evidence_commit_boundary",)

    def __init__(self, evidence_commit_boundary: Any = None) -> None:
        # 复用已有 EvidenceCommitBoundary（duck typing；不新增证据库 / 不新增证据内核）。
        self._evidence_commit_boundary = evidence_commit_boundary

    def commit(self, request: Any) -> CanaryEvidenceCommitResult:
        """CanaryEvidenceCommitRequest -> CanaryEvidenceCommitResult（Fail-Closed，复用 EvidenceCommitBoundary）。

        - request is None → BLOCK。
        - runtime_evidence_record is None → BLOCK。
        - capture_status != EVIDENCE_CAPTURE_READY → BLOCK。
        - evidence_reference missing → BLOCK。
        ALLOW：valid CanaryRuntimeEvidenceRecord → 装配 EvidenceCommitRequest 并委托
              已有 EvidenceCommitBoundary.commit()，映射 EvidenceCommitRef.status → EVIDENCE_COMMIT_READY。
        """
        # A. request is None → BLOCK。
        if request is None:
            return self._block(_MISSING_REQUEST_REASON)
        # B. runtime_evidence_record is None → BLOCK。
        runtime_evidence_record = getattr(request, "runtime_evidence_record", None)
        if runtime_evidence_record is None:
            return self._block(_MISSING_RUNTIME_EVIDENCE_REASON)
        # C. capture_status != EVIDENCE_CAPTURE_READY → BLOCK。
        capture_status = getattr(runtime_evidence_record, "capture_status", "")
        if capture_status != EVIDENCE_CAPTURE_READY_STATUS:
            return self._block(f"{_NOT_CAPTURED_REASON}: {capture_status}")
        # D. evidence_reference missing → BLOCK。
        evidence_reference = getattr(runtime_evidence_record, "evidence_reference", "")
        if not evidence_reference:
            return self._block(_MISSING_EVIDENCE_REF_REASON)
        # E. ALLOW：复用已有 EvidenceCommitBoundary —— 将 CanaryRuntimeEvidenceRecord 装配为
        #    EvidenceCommitRequest（status=EVIDENCE_READY / execution_id=evidence_reference /
        #    evidence_anchor=evidence_reference），委托已有 EvidenceCommitBoundary.commit() 生成
        #    EvidenceCommitRef（不写入证据库 / 不触网 / 不读 filesystem / 不创建真实 Finding）。
        if self._evidence_commit_boundary is None:
            return self._block("no existing evidence commit boundary wired")
        evidence_commit_request = EvidenceCommitRequest(
            evidence_finalization_ref=runtime_evidence_record,
            execution_id=str(evidence_reference),
            evidence_anchor=str(evidence_reference),
            status="EVIDENCE_READY",
        )
        evidence_commit_ref: EvidenceCommitRef = self._evidence_commit_boundary.commit(evidence_commit_request)
        existing_status = getattr(evidence_commit_ref, "status", "")
        return CanaryEvidenceCommitResult(
            commit_status=EVIDENCE_COMMIT_READY if existing_status == COMMIT_READY else EVIDENCE_COMMIT_BLOCKED,
            evidence_commit_ref=evidence_commit_ref,
            reason=str(getattr(evidence_commit_ref, "reason", "")),
        )

    @staticmethod
    def _block(reason: str) -> CanaryEvidenceCommitResult:
        """Fail-Closed：构造一个 BLOCK 证据 commit 结果。"""
        return CanaryEvidenceCommitResult(
            commit_status=EVIDENCE_COMMIT_BLOCKED,
            evidence_commit_ref=None,
            reason=reason,
        )
