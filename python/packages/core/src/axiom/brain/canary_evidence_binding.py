# -*- coding: utf-8 -*-
"""
Evidence Binding 最小持久化绑定层（AT31）。

对齐 PHASE6-FINAL-EVIDENCE-PACKAGE-BOUNDARY.md：

    FinalEvidencePackageRef（AT30）
          |
          v   绑定（只读装配）
EvidenceBindingRecord（不可变；Fail-Closed）

职责：
  - EvidenceBindingRecord：不可变记录，最小字段 evidence_anchor / audit_digest /
    verifier_signature / created_from_final_package（+ status / reason）。
  - EvidenceBinding.bind(final_package_ref)：从 FinalEvidencePackageRef 只读装配绑定记录。

不变量：
  - audit_digest 必须来自已有 GateAuditEvent digest（透传 FinalEvidencePackageRef.audit_digest，
    不重新生成）。
  - verifier_signature 必须来自已有 verification 信息（透传 verifier_id + verified_at，
    不自己验证 finding / 不自己生成 verdict）。
  - 不修改 evidence source。

Fail-Closed（缺任一字段即 BLOCK / refuse binding）：
  - final evidence package ref 缺失
  - final package 非 ALLOW
  - evidence anchor 缺失
  - audit digest 缺失
  - verifier signature 缺失

禁止（结构性保证）：
  - 自己生成 verdict（不接触 FindingRecord.verdict，不判定）。
  - 自己验证 finding（不触发 verifier / 不重跑证据）。
  - 修改 evidence source（只读 pulling FinalEvidencePackageRef 字段）。
  - 触网（不 import socket/http/urllib/requests；无 I/O）。
  - 写授权文件（不读写 configs/local/authorized_canary.json）。
  - 自动提交 bounty（仅持久化绑定记录；提交由人工完成）。
  - 执行 runner（不 import run_targeted_audit）。
  - 重写 reporting/models.py（仅新增独立模块）。

依赖方向单向：本模块 import FinalEvidencePackageRef（AT30），不反向 import canary_controller。
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Optional

from axiom.brain.canary_evidence_finalizer import FinalEvidencePackageRef

# 绑定状态。
BIND_ALLOWED = "ALLOW"
BIND_BLOCK = "BLOCK"

# Fail-Closed 原因。
_MISSING_REF_REASON = "missing final evidence package ref"
_NOT_ALLOWED_REASON = "final evidence package not allowed"
_MISSING_ANCHOR_REASON = "missing evidence anchor"
_MISSING_AUDIT_REASON = "missing audit digest"
_MISSING_VERIFIER_REASON = "missing verifier signature"


@dataclass(frozen=True)
class EvidenceBindingRecord:
    """证据绑定记录（不可变；由 FinalEvidencePackageRef 装配产生）。

    status ∈ {"ALLOW", "BLOCK"}：
      - ALLOW：四锚点齐备，绑定已持久化。
      - BLOCK：Fail-Closed，refuse binding。
    """

    evidence_anchor: str
    audit_digest: str
    verifier_signature: str
    created_from_final_package: str
    status: str  # "ALLOW" | "BLOCK"
    reason: str = ""


class EvidenceBinding:
    """Evidence Binding 最小持久化绑定层（AT31）。

    FinalEvidencePackageRef -> EvidenceBindingRecord。只读装配；Fail-Closed。
    """

    __slots__ = ()

    def bind(self, final_package_ref: Optional[Any]) -> EvidenceBindingRecord:
        """装配 EvidenceBindingRecord；缺 final package ref / 非 ALLOW / 缺
        evidence_anchor / audit_digest / verifier_signature 时 Fail-Closed 返回 BLOCK。"""

        # 1. final package ref（Fail-Closed）
        if final_package_ref is None:
            return self._block(_MISSING_REF_REASON)

        # 2. final package 必须 ALLOW（Fail-Closed）
        if self._status(final_package_ref) != BIND_ALLOWED:
            return self._block(_NOT_ALLOWED_REASON)

        # 3. evidence anchor（只读 pulling）
        anchor = self._anchor(final_package_ref)
        if not anchor:
            return self._block(_MISSING_ANCHOR_REASON)

        # 4. audit digest（透传，不重新生成）
        digest = self._digest(final_package_ref)
        if not digest:
            return self._block(_MISSING_AUDIT_REASON)

        # 5. verifier signature（透传已有 verification，不自己验证 / 不自己生成 verdict）
        signature = self._signature(final_package_ref)
        if not signature:
            return self._block(_MISSING_VERIFIER_REASON)

        return EvidenceBindingRecord(
            evidence_anchor=anchor,
            audit_digest=digest,
            verifier_signature=signature,
            created_from_final_package=self._package_ref(final_package_ref),
            status=BIND_ALLOWED,
        )

    # ------------------------------------------------------------------
    # 内部辅助（只读 pulling，不修改 source）
    # ------------------------------------------------------------------
    @staticmethod
    def _status(ref: Any) -> str:
        return str(getattr(ref, "status", "") or "")

    @staticmethod
    def _anchor(ref: Any) -> str:
        """evidence anchor：evidence_refs + execution_evidence_ref 拼接（逗号分隔）。"""
        refs = getattr(ref, "evidence_refs", ()) or ()
        parts = [str(r) for r in refs]
        ex = str(getattr(ref, "execution_evidence_ref", "") or "")
        if ex:
            parts.append(ex)
        return ",".join(parts)

    @staticmethod
    def _digest(ref: Any) -> str:
        """audit digest：透传 FinalEvidencePackageRef.audit_digest（来自 GateAuditEvent）。"""
        return str(getattr(ref, "audit_digest", "") or "")

    @staticmethod
    def _signature(ref: Any) -> str:
        """verifier signature：透传已有 verifier_id + verified_at（来自 verification 信息）。"""
        vid = str(getattr(ref, "verifier_id", "") or "")
        at = str(getattr(ref, "verified_at", "") or "")
        return f"{vid}@{at}" if vid or at else ""

    @staticmethod
    def _package_ref(ref: Any) -> str:
        """created_from_final_package：引用最终证据包的 fingerprint。"""
        return str(getattr(ref, "fingerprint", "") or "")

    @staticmethod
    def _block(reason: str) -> EvidenceBindingRecord:
        """Fail-Closed：构造一个 BLOCK 绑定记录（refuse binding）。"""
        return EvidenceBindingRecord(
            evidence_anchor="",
            audit_digest="",
            verifier_signature="",
            created_from_final_package="",
            status=BIND_BLOCK,
            reason=reason,
        )
