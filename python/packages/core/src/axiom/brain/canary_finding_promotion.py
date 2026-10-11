# -*- coding: utf-8 -*-
"""
FindingPromotionBoundary（AT136-145）。

建立 Finding Promotion Boundary Contract：FindingCandidateRef → FindingPromotionBoundary →
FindingPromotionDecision。PROMOTION_READY != Finding，只表示「具备进入 Finding Promotion 流程的条件」。

职责：
  - FindingPromotionRequest（frozen）：promotion 请求（candidate_ref / evidence_ref / execution_id）。
  - FindingPromotionDecision（frozen）：promotion 裁决（candidate_id / status / reason /
    verifier_required）。
  - FindingPromotionBoundary.evaluate(candidate_ref)：将 FindingCandidateRef 装配为
    FindingPromotionDecision（finding promotion 边界契约）。

Promotion 检查规则（Fail-Closed）：
  A. candidate_ref 缺失 → BLOCK。
  B. candidate status != CANDIDATE_READY → Block。
  C. evidence_ref 缺失 → BLOCK。
  D. 通过 → PROMOTION_READY。

关键约束（只建立 promotion 裁决，禁止进入真实 finding 处理）：
  - PROMOTION_READY != Finding：只产生裁决（FindingPromotionDecision），不创建真实 Finding。
  - 不调用 FindingStore（不 import FindingStore / findings.models）。
  - 不创建 Finding 实例（不 create Finding()；不 persist()）。
  - 不既接 PromotionGate（不 import PromotionGate；不调用 promote()）—— 本阶段只建立边界。
  - 不触发 Bounty Submission（不 import requests/httpx；不引用 submit_bounty）。
  - 不读取 filesystem（不 import os/json/Path；不打开任何文件）。
  - 不触发 Live Canary（不 import canary_activation_gate / canary_runtime_executor）。
  - 不修改 EvidenceBinding（不 import EvidenceBinding / canary_evidence_binding）。
  - candidate_id / evidence_ref / execution_id 仅透传 candidate_ref 字段，不伪造。
  - verifier_required 默认真（true）：promotion 需人工/独立验证器裁决。

依赖方向：本模块不 import canary_runtime_boundary / canary_controller / reporting / findings
原语 / PromotionGate / evidence binding / activation gate / execution executor（避免循环依赖）。
仅 duck typing 读取 candidate_ref 字段。

禁止：
  - 修改 findings/models.py（不 import findings.models）。
  - 调用 FindingStore（不 import FindingStore / findings.models）。
  - 创建 Finding 实例（不 create Finding()；不 persist()）。
  - 既接 PromotionGate（不 import PromotionGate；不调用 promote()）。
  - 触发 Bounty Submission（不 import requests/httpx；不引用 submit_bounty）。
  - 读取 filesystem（不 import os/json/Path；不打开任何文件）。
  - 触发 Live Canary（不 import activation gate / runtime executor）。
  - 修改 EvidenceBinding（不 import EvidenceBinding / canary_evidence_binding）。
  - 修改入参（candidate_ref；只读 pulling）。
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Optional

# promotion 状态。
PROMOTION_READY = "PROMOTION_READY"
PROMOTION_BLOCKED = "BLOCK"

# verifier 要求。
VERIFIER_REQUIRED_DEFAULT = True

# Fail-Closed 原因。
_MISSING_CANDIDATE_REASON = "missing candidate ref"
_NOT_READY_REASON = "candidate not ready"
_MISSING_EVIDENCE_REF_REASON = "missing evidence_ref"


@dataclass(frozen=True)
class FindingPromotionRequest:
    """FindingPromotionRequest（frozen）：promotion 请求。

    candidate_ref — 候选引用（FindingCandidateRef）。
    evidence_ref — 证据引用。
    execution_id — 执行 ID。
    """

    candidate_ref: Any
    evidence_ref: str = ""
    execution_id: str = ""


@dataclass(frozen=True)
class FindingPromotionDecision:
    """FindingPromotionDecision（frozen）：promotion 裁决。

    status ∈ {"PROMOTION_READY", "BLOCK"}。
    candidate_id — 候选 ID（透传 candidate_ref.candidate_id）。
    verifier_required — 是否需验证器裁决（默认 true）。
    """

    candidate_id: str
    status: str
    reason: str = ""
    verifier_required: bool = VERIFIER_REQUIRED_DEFAULT


class FindingPromotionBoundary:
    """FindingPromotionBoundary：finding promotion 边界（只建 FindingPromotionDecision）。"""

    __slots__ = ()

    def evaluate(self, candidate_ref: Any) -> FindingPromotionDecision:
        """装配 FindingCandidateRef → FindingPromotionDecision（finding promotion 边界契约）。

        Fail-Closed（A/B/C）：
          - candidate_ref 缺失 → BLOCK。
          - status != CANDIDATE_READY → BLOCK。
          - evidence_ref 缺失 → BLOCK。
        """
        # A. candidate_ref 缺失 → BLOCK。
        if candidate_ref is None:
            return self._block(_MISSING_CANDIDATE_REASON)
        # B. status != CANDIDATE_READY → BLOCK。
        if getattr(candidate_ref, "status", "") != "CANDIDATE_READY":
            return self._block(
                f"{_NOT_READY_REASON}: {getattr(candidate_ref, 'status', '')}"
            )
        # C. evidence_ref 缺失 → BLOCK。
        evidence_ref = str(getattr(candidate_ref, "evidence_ref", ""))
        if not evidence_ref:
            return self._block(_MISSING_EVIDENCE_REF_REASON)
        # 仅 CANDIDATE_READY 通过：只产生裁决，不创建真实 Finding、不持久化、
        # 不调用 FindingStore、不既接 PromotionGate、不触发 Bounty Submission、
        # 不触发 Live Canary。
        return FindingPromotionDecision(
            candidate_id=str(getattr(candidate_ref, "candidate_id", "")),
            status=PROMOTION_READY,
            verifier_required=VERIFIER_REQUIRED_DEFAULT,
        )

    @staticmethod
    def _block(reason: str) -> FindingPromotionDecision:
        """Fail-Closed：构造一个 BLOCK promotion 裁决。"""
        return FindingPromotionDecision(
            candidate_id="",
            status=PROMOTION_BLOCKED,
            reason=reason,
            verifier_required=VERIFIER_REQUIRED_DEFAULT,
        )
