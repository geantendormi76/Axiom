# -*- coding: utf-8 -*-
"""
Evidence Finalizer 最小装配层（AT30）。

对齐 PHASE6-FINAL-EVIDENCE-PACKAGE-BOUNDARY.md 的依赖方向：

    CanaryController（终态 + terminal artifacts）
          |
          v   请求 finalize（terminal state / audit_events / trace ref / finding）
Evidence Finalizer（本模块：只做装配 —— 锚点对账 + audit digest + verifier signature 绑定）
          |
          v   调用既有能力（只读 / 生成草稿，不重实现）
Existing Evidence primitives（ExecutionRecord / AuditCheckpoint / ExecutionTraceRecorder /
                              BountySubmissionPackage）

职责：
  - finalize(terminal_state, audit_events, execution_trace_ref, finding, ...)
      -> FinalEvidencePackageRef（不可变引用；Fail-Closed）。
  - 组合已有对象：
      * BountySubmissionPackage.compose_from_finding（调用既定逻辑，不重实现）—— 有 endpoint 时绑定 package_title。
      * ExecutionRecord.evidence_ref（证据锚点）—— 有 execution_record 时绑定。
      * AuditCheckpoint / ExecutionTraceRecorder —— 经 execution_trace_ref 引用绑定。
      * GateAuditEvent 序列 —— 计算不可变 audit digest。
      * FindingRecord.verification —— verifier signature 绑定。

Fail-Closed（缺任一即 BLOCK / refuse finalize）：
  - terminal state 缺失
  - audit events 缺失 / 空
  - finding reference 缺失
  - verifier evidence 缺失 / 未批准（independent_verified 为假 或 verdict ∉ {VERIFIED, CORRECTED}）

禁止（结构性保证）：
  - 重新定义 EvidenceRecord（复用既有 ExecutionRecord / FindingRecord）。
  - 复制 reporting/models.py 逻辑（仅调用 BountySubmissionPackage.compose_from_finding）。
  - 修改 verdict / finding（只读；compose_from_finding 生成新包，不改写 finding）。
  - 触网（不 import socket/http/urllib/requests；hashlib 为纯计算，无 I/O）。
  - 写授权文件（不读写 configs/local/authorized_canary.json）。
  - 自动提交 bounty（仅生成引用 + 草稿；提交由人工完成）。
  - 执行 runner（不 import run_targeted_audit）。

依赖方向单向向下：本模块可 import reporting / findings / ast / brain.canary_audit_adapter，
但不得反向 import canary_controller，避免循环依赖。
"""
from __future__ import annotations

import hashlib
from dataclasses import dataclass
from typing import Any, Optional, Sequence

from axiom.ast.models import EndpointIR
from axiom.brain.canary_audit_adapter import GateAuditEvent
from axiom.reporting.models import BountySubmissionPackage

# 最终证据包状态。
PACKAGE_ALLOWED = "ALLOW"
PACKAGE_BLOCK = "BLOCK"

# 已批准独立复核的判定取值。
_APPROVED_VERDICTS = frozenset({"VERIFIED", "CORRECTED"})

# Fail-Closed 原因。
_MISSING_TERMINAL_REASON = "missing terminal state"
_MISSING_AUDIT_REASON = "missing audit events"
_MISSING_FINDING_REASON = "missing finding reference"
_MISSING_VERIFIER_REASON = "missing verifier evidence"


@dataclass(frozen=True)
class FinalEvidencePackageRef:
    """最终证据包引用（不可变；只读装配产物，不固化完整包体）。

    status ∈ {"ALLOW", "BLOCK"}：
      - ALLOW：四锚点（terminal / audit / verifier / evidence）齐备，包已装配。
      - BLOCK：Fail-Closed，refuse finalize。
    """

    terminal_state: str
    status: str  # "ALLOW" | "BLOCK"
    finding_id: str = ""
    fingerprint: str = ""
    audit_digest: str = ""
    verification_verdict: Optional[str] = None
    verifier_id: Optional[str] = None
    verified_at: Optional[str] = None
    evidence_refs: tuple[str, ...] = ()
    trace_anchor: tuple[str, ...] = ()
    execution_trace_ref: str = ""
    execution_evidence_ref: str = ""
    package_title: str = ""
    reason: str = ""


class EvidenceFinalizer:
    """Evidence Finalizer 最小装配层（AT30）。

    输入: terminal state / audit_events / execution trace reference / finding reference
    输出: FinalEvidencePackageRef（Fail-Closed）

    只组合已有对象，不复制 reporting/models.py 逻辑；不修改 verdict / finding；不触网；
    不写授权文件；不自动提交 bounty。
    """

    __slots__ = ()

    def finalize(
        self,
        *,
        terminal_state: Optional[str],
        audit_events: Optional[Sequence[GateAuditEvent]],
        execution_trace_ref: Optional[str],
        finding: Optional[Any],
        execution_record: Optional[Any] = None,
        endpoint: Optional[Any] = None,
        target_scope: str = "",
    ) -> FinalEvidencePackageRef:
        """装配 FinalEvidencePackageRef；缺 terminal state / audit events / finding /
        verifier evidence 时 Fail-Closed 返回 BLOCK。"""

        # 1. terminal state（Fail-Closed）
        if not terminal_state:
            return self._block(_MISSING_TERMINAL_REASON)

        # 2. audit events（Fail-Closed）
        if not audit_events:
            return self._block(_MISSING_AUDIT_REASON)

        # 3. finding reference（Fail-Closed）
        if finding is None:
            return self._block(_MISSING_FINDING_REASON)

        # 4. verifier evidence（Fail-Closed）—— 只读，不改写 finding.verification
        vsummary = getattr(finding, "verification", None)
        if not vsummary or not getattr(vsummary, "independent_verified", False):
            return self._block(_MISSING_VERIFIER_REASON)
        verdict = getattr(vsummary, "verdict", None)
        verified_at = getattr(vsummary, "verified_at", None)
        if verdict not in _APPROVED_VERDICTS or not verified_at:
            return self._block(_MISSING_VERIFIER_REASON)

        # 5. evidence anchor（只读 pulling）
        evidence_refs = tuple(getattr(finding, "evidence_refs", []) or [])
        trace_anchor = tuple(
            f"{getattr(t, 'step_type', '')}:{getattr(t, 'file_path', '')}:{getattr(t, 'line', '')}"
            for t in (getattr(finding, "trace", []) or [])
        )

        # 6. audit digest（不可变派生：SHA-256 over 规范化 gate_name:decision 序列）
        audit_digest = self._digest_audit_events(list(audit_events))

        # 7. execution evidence anchor（可选：ExecutionRecord.evidence_ref）
        execution_evidence_ref = str(getattr(execution_record, "evidence_ref", "") or "")

        # 8. 组合既有 BountySubmissionPackage（有 endpoint 时；调用既定逻辑，不重实现）
        package_title = ""
        if endpoint is not None and finding is not None:
            package = BountySubmissionPackage.compose_from_finding(
                finding=finding,
                endpoint=endpoint,  # type: ignore[arg-type]
                target_scope=target_scope,
            )
            package_title = str(getattr(package, "title", ""))

        return FinalEvidencePackageRef(
            terminal_state=str(terminal_state),
            status=PACKAGE_ALLOWED,
            finding_id=str(getattr(finding, "finding_id", "")),
            fingerprint=str(getattr(finding, "fingerprint", "")),
            audit_digest=audit_digest,
            verification_verdict=str(verdict),
            verifier_id=str(getattr(vsummary, "verifier_id", "") or ""),
            verified_at=str(verified_at),
            evidence_refs=evidence_refs,
            trace_anchor=trace_anchor,
            execution_trace_ref=str(execution_trace_ref or ""),
            execution_evidence_ref=execution_evidence_ref,
            package_title=package_title,
        )

    # ------------------------------------------------------------------
    # 内部辅助
    # ------------------------------------------------------------------
    @staticmethod
    def _digest_audit_events(events: Sequence[GateAuditEvent]) -> str:
        """对规范化 gate_name:decision:invariant_checksum 序列计算不可变 SHA-256 digest（纯计算，无 I/O）。

        并入 invariant_checksum：审计决策记录的四因子校验值纳入审计指纹，
        经 EvidenceBindingStore Append-only 持久化（复用既有审计持久化机制）。
        """
        lines = [
            f"{getattr(e, 'gate_name', '')}:{getattr(e, 'decision', '')}:"
            f"{getattr(e, 'invariant_checksum', '')}"
            for e in events
        ]
        payload = "\n".join(lines).encode("utf-8")
        return hashlib.sha256(payload).hexdigest()

    @staticmethod
    def _block(reason: str) -> FinalEvidencePackageRef:
        """Fail-Closed：构造一个 BLOCK 引用（refuse finalize）。"""
        return FinalEvidencePackageRef(terminal_state="", status=PACKAGE_BLOCK, reason=reason)
