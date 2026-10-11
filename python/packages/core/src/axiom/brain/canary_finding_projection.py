# -*- coding: utf-8 -*-
"""
FindingProjectionBoundary（AT126-135）。

建立 Finding Projection Boundary Contract：EvidenceCommitRef → FindingProjectionBoundary →
FindingCandidateRef。Candidate != Finding，这里只产生投影引用，不生成正式 Finding。

职责：
  - FindingProjectionRequest（frozen）：投影请求（evidence_commit_ref / execution_id / evidence_ref）。
  - FindingCandidateRef（frozen）：候选引用（candidate_id / evidence_ref / execution_id /
    status / reason）。
  - FindingProjectionBoundary.project(commit_ref)：将 EvidenceCommitRef 装配为
    FindingCandidateRef（finding 投影边界契约）。

投影检查规则（Fail-Closed）：
  A. commit_ref 缺失 → BLOCK。
  B. status != COMMIT_READY → BLOCK。
  C. execution_id 缺失 → BLOCK。
  D. 通过 → CANDIDATE_READY。

关键约束（只建立投影引用，禁止进入真实 finding 处理）：
  - Candidate != Finding：只产生投影引用（FindingCandidateRef），不生成正式 Finding。
  - 不调用 FindingStore（不 import FindingStore / findings.models）。
  - 不生成正式 Finding（不 create Finding()；不 persist()）。
  - 不修改 findings/models.py 原语（不 import findings.models / findings 原语）。
  - 不进入 Bounty Submission（不 import requests/httpx；不引用 submit_bounty）。
  - 不读取 filesystem（不 import os/json/Path；不打开任何文件）。
  - 不触发 Live Canary（不 import canary_activation_gate / canary_runtime_executor）。
  - 不修改 EvidenceBinding（不 import EvidenceBinding / canary_evidence_binding）。
  - candidate_id / evidence_ref / execution_id 仅透传 commit_ref 字段，不伪造。

依赖方向：本模块不 import canary_runtime_boundary / canary_controller / reporting / findings
原语 / evidence binding / activation gate / execution executor（避免循环依赖）。仅 duck typing
读取 commit_ref 字段。

禁止：
  - 修改 findings/models.py（不 import findings.models）。
  - 调用 FindingStore（不 import FindingStore / findings.models）。
  - 生成正式 Finding（不 create Finding()；不 persist()）。
  - 进入 Bounty Submission（不 import requests/httpx；不引用 submit_bounty）。
  - 读取 filesystem（不 import os/json/Path；不打开任何文件）。
  - 触发 Live Canary（不 import activation gate / runtime executor）。
  - 修改 EvidenceBinding（不 import EvidenceBinding / canary_evidence_binding）。
  - 修改入参（commit_ref；只读 pulling）。
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Optional

# projection 状态。
CANDIDATE_READY = "CANDIDATE_READY"
CANDIDATE_BLOCKED = "BLOCK"

# Fail-Closed 原因。
_MISSING_COMMIT_REASON = "missing commit ref"
_NOT_READY_REASON = "commit not ready"
_MISSING_EXECUTION_ID_REASON = "missing execution_id"


@dataclass(frozen=True)
class FindingProjectionRequest:
    """FindingProjectionRequest（frozen）：投影请求。

    evidence_commit_ref — 证据 commit 引用（EvidenceCommitRef）。
    execution_id — 执行 ID。
    evidence_ref — 证据引用。
    """

    evidence_commit_ref: Any
    execution_id: str = ""
    evidence_ref: str = ""


@dataclass(frozen=True)
class FindingCandidateRef:
    """FindingCandidateRef（frozen）：候选引用（Candidate != Finding）。

    status ∈ {"CANDIDATE_READY", "BLOCK"}。
    candidate_id — 候选 ID（透传 commit_ref.commit_id）。
    evidence_ref — 证据引用（透传 commit_ref.evidence_ref = execution_id）。
    execution_id — 执行 ID（透传 commit_ref.evidence_ref）。
    """

    candidate_id: str
    evidence_ref: str
    execution_id: str
    status: str
    reason: str = ""


class FindingProjectionBoundary:
    """FindingProjectionBoundary：finding 投影边界（只建 FindingCandidateRef）。"""

    __slots__ = ()

    def project(self, commit_ref: Any) -> FindingCandidateRef:
        """装配 EvidenceCommitRef → FindingCandidateRef（finding 投影边界契约）。

        Fail-Closed（A/B/C）：
          - commit_ref 缺失 → BLOCK。
          - status != COMMIT_READY → BLOCK。
          - execution_id 缺失 → BLOCK。
        """
        # A. commit_ref 缺失 → BLOCK。
        if commit_ref is None:
            return self._block(_MISSING_COMMIT_REASON)
        # B. status != COMMIT_READY → BLOCK。
        if getattr(commit_ref, "status", "") != "COMMIT_READY":
            return self._block(f"{_NOT_READY_REASON}: {getattr(commit_ref, 'status', '')}")
        # C. execution_id 缺失 → BLOCK（commit_ref.evidence_ref 为 execution_id）。
        execution_id = str(getattr(commit_ref, "evidence_ref", ""))
        if not execution_id:
            return self._block(_MISSING_EXECUTION_ID_REASON)
        # 仅 COMMIT_READY 通过：只产生投影引用，不生成正式 Finding、不持久化、
        # 不调用 FindingStore、不进入 Bounty Submission、不触发 Live Canary。
        return FindingCandidateRef(
            candidate_id=str(getattr(commit_ref, "commit_id", "")),
            evidence_ref=execution_id,
            execution_id=execution_id,
            status=CANDIDATE_READY,
        )

    @staticmethod
    def _block(reason: str) -> FindingCandidateRef:
        """Fail-Closed：构造一个 BLOCK 候选引用。"""
        return FindingCandidateRef(
            candidate_id="",
            evidence_ref="",
            execution_id="",
            status=CANDIDATE_BLOCKED,
            reason=reason,
        )
