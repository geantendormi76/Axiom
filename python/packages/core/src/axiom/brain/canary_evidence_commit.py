# -*- coding: utf-8 -*-
"""
EvidenceCommitBoundary（AT116-125）。

建立 Evidence Commit Boundary Contract：EvidenceFinalizationRecord → EvidenceCommitBoundary →
EvidenceCommitRef。commit 只是 contract 状态，不是实际 evidence 写入。

职责：
  - EvidenceCommitRequest（frozen）：commit 请求（evidence_finalization_ref / execution_id /
    evidence_anchor / status）。
  - EvidenceCommitRef（frozen）：commit 引用（commit_id / evidence_ref / status / reason）。
  - EvidenceCommitBoundary.commit(finalization_record)：将 EvidenceFinalizationRecord 装配为
    EvidenceCommitRef（证据 commit 边界契约）。

Commit 检查规则（Fail-Closed）：
  A. finalization_record 缺失 → BLOCK。
  B. status != EVIDENCE_READY → Block。
  C. execution_id 缺失 → BLOCK。
  D. 通过 → COMMIT_READY。

关键约束（只建立 commit contract/ref，禁止进入真实 evidence 处理）：
  - commit 只是 contract 状态（「证据是否已 commit」的记录），不是实际 evidence 写入。
  - 不调用真实 EvidenceStore（不 import EvidenceStore / EvidenceBindingStore）。
  - 不写 filesystem（不 import os/json/Path；不打开/写入任何文件）。
  - 不修改 canary_evidence_binding.py 原语（不 import EvidenceBinding / canary_evidence_binding）。
  - 不生成 Finding（不 import findings models）。
  - 不提交 bounty（不 import requests/httpx；不引用 submit_bounty）。
  - 不触发真实 Canary（不 import canary_activation_gate / canary_runtime_executor）。
  - commit_id / evidence_ref 仅透传 finalization_record 字段，不伪造。

依赖方向：本模块不 import canary_runtime_boundary / canary_controller / reporting / evidence
binding / findings 原语 / execution adapter / evidence finalizer 原语（避免循环依赖）。仅 duck
typing 读取 finalization_record 字段。

禁止：
  - 写 filesystem（不 import os/json/Path；不打开/写入任何文件）。
  - 调用真实 EvidenceStore（不 import EvidenceStore / canary_evidence_binding_store）。
  - 触网（不 import requests/httpx/socket/urllib）。
  - 修改 evidence binding（不 import evidence binding/finalizer 原语）。
  - 创建 Finding（不 import findings models）。
  - 自动提交 bounty。
  - 触发真实 Canary（不 import activation gate / runtime executor）。
  - 修改入参（finalization_record；只读 pulling）。
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Optional

# commit 状态。
COMMIT_READY = "COMMIT_READY"
COMMIT_BLOCKED = "BLOCK"

# Fail-Closed 原因。
_MISSING_FINALIZATION_REASON = "missing finalization record"
_NOT_READY_REASON = "finalization not ready"
_MISSING_EXECUTION_ID_REASON = "missing execution_id"


@dataclass(frozen=True)
class EvidenceCommitRequest:
    """EvidenceCommitRequest（frozen）：commit 请求。

    evidence_finalization_ref — 证据最终化记录（EvidenceFinalizationRecord）。
    execution_id — 执行 ID。
    evidence_anchor — 证据锚点。
    status — commit 状态。
    """

    evidence_finalization_ref: Any
    execution_id: str = ""
    evidence_anchor: str = ""
    status: str = ""


@dataclass(frozen=True)
class EvidenceCommitRef:
    """EvidenceCommitRef（frozen）：commit 引用。

    status ∈ {"COMMIT_READY", "BLOCK"}。
    commit_id — commit ID（透传 finalization_record.evidence_anchor）。
    evidence_ref — 证据引用（透传 finalization_record.execution_id）。
    """

    commit_id: str
    evidence_ref: str
    status: str
    reason: str = ""


class EvidenceCommitBoundary:
    """EvidenceCommitBoundary：证据 commit 边界（只建 EvidenceCommitRef）。"""

    __slots__ = ()

    def commit(self, finalization_record: Any) -> EvidenceCommitRef:
        """装配 EvidenceFinalizationRecord → EvidenceCommitRef（证据 commit 边界契约）。

        Fail-Closed（A/B/C）：
          - finalization_record 缺失 → BLOCK。
          - status != EVIDENCE_READY → BLOCK。
          - execution_id 缺失 → BLOCK。
        """
        # A. finalization_record 缺失 → BLOCK。
        if finalization_record is None:
            return self._block(_MISSING_FINALIZATION_REASON)
        # B. status != EVIDENCE_READY → BLOCK。
        if getattr(finalization_record, "status", "") != "EVIDENCE_READY":
            return self._block(
                f"{_NOT_READY_REASON}: {getattr(finalization_record, 'status', '')}"
            )
        # C. execution_id 缺失 → BLOCK。
        execution_id = str(getattr(finalization_record, "execution_id", ""))
        if not execution_id:
            return self._block(_MISSING_EXECUTION_ID_REASON)
        # 仅 EVIDENCE_READY 通过：透传 finalization_record 字段，不修改、不写入 EvidenceStore、
        # 不生成 Finding、不提交 bounty、不触发真实 Canary。
        return EvidenceCommitRef(
            commit_id=str(getattr(finalization_record, "evidence_anchor", execution_id)),
            evidence_ref=execution_id,
            status=COMMIT_READY,
        )

    @staticmethod
    def _block(reason: str) -> EvidenceCommitRef:
        """Fail-Closed：构造一个 BLOCK commit 引用。"""
        return EvidenceCommitRef(
            commit_id="",
            evidence_ref="",
            status=COMMIT_BLOCKED,
            reason=reason,
        )
