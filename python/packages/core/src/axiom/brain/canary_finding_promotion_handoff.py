# -*- coding: utf-8 -*-
"""
FindingPromotionHandoffBoundary（AT146-155）。

建立 Finding Promotion Handoff Boundary：FindingPromotionDecision →
FindingPromotionHandoffBoundary → PromotionHandoffRef。

此模块只是交接边界（handoff boundary），不实现 verifier / gate / finding creation / promotion。

职责：
  - PromotionHandoffRequest（frozen）：交接请求（promotion_decision / candidate_id / evidence_ref）。
  - PromotionHandoffRef（frozen）：交接引用（candidate_id / handoff_status / reason）。
  - FindingPromotionHandoffBoundary.evaluate(promotion_decision)：将 FindingPromotionDecision
    装配为 PromotionHandoffRef（finding promotion 交接边界契约）。

交接检查规则（Fail-Closed）：
  A. promotion_decision 缺失 → BLOCK。
  B. status != PROMOTION_READY → BLOCK。
  C. candidate_id 缺失 → BLOCK。
  D. 通过 → READY_FOR_EXISTING_PROMOTION_PIPELINE。

关键约束（只建立交接引用，禁止进入真实晋级处理）：
  - 不既接 PromotionGate：不 import PromotionGate；不调用 promote() / check_promotable()。
  - 不既接 IndependentVerifier：不 import IndependentVerifier；不调用 verify()。
  - 不创建真实 Finding：不 create Finding()；不 persist()。
  - 不既接 findings.models：不 import findings.models / findings 原语。
  - 不进入 Bounty Submission：不 import requests/httpx；不引用 submit_bounty。
  - 不读取 filesystem：不 import os/json/Path；不打开任何文件。
  - 不触发 Live Canary：不 import canary_activation_gate / canary_runtime_executor。
  - 不修改 EvidenceBinding / evidence binding 原语。
  - candidate_id / evidence_ref 仅透传 promotion_decision 字段，不伪造。
  - handoff_status 表示「具备进入现有 Promotion 流水线（真实 PromotionGate）的条件」，
    但本模块不执行真实晋级。

依赖方向：本模块不 import canary_runtime_boundary / canary_controller / reporting / findings
原语 / PromotionGate / IndependentVerifier / evidence binding / activation gate / execution
executor（避免循环依赖）。仅 duck typing 读取 promotion_decision 字段。

禁止：
  - 调用 PromotionGate.promote() / check_promotable()（不 import PromotionGate）。
  - 调用 IndependentVerifier.verify()（不 import IndependentVerifier）。
  - 创建真实 Finding（不 create Finding()；不 persist()）。
  - 既接 findings.models（不 import findings.models / findings 原语）。
  - 进入 Bounty Submission（不 import requests/httpx；不引用 submit_bounty）。
  - 读取 filesystem（不 import os/json/Path；不打开任何文件）。
  - 触发 Live Canary（不 import activation gate / runtime executor）。
  - 修改 EvidenceBinding（不 import EvidenceBinding / canary_evidence_binding）。
  - 修改入参（promotion_decision；只读 pulling）。
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Optional

# 交接状态。
HANDOFF_READY = "READY_FOR_EXISTING_PROMOTION_PIPELINE"
HANDOFF_BLOCKED = "BLOCK"

# Fail-Closed 原因。
_MISSING_DECISION_REASON = "missing promotion decision"
_NOT_READY_REASON = "promotion decision not ready"
_MISSING_CANDIDATE_ID_REASON = "missing candidate_id"


@dataclass(frozen=True)
class PromotionHandoffRequest:
    """PromotionHandoffRequest（frozen）：交接请求。

    promotion_decision — 晋级裁决（FindingPromotionDecision）。
    candidate_id — 候选 ID。
    evidence_ref — 证据引用。
    """

    promotion_decision: Any
    candidate_id: str = ""
    evidence_ref: str = ""


@dataclass(frozen=True)
class PromotionHandoffRef:
    """PromotionHandoffRef（frozen）：交接引用。

    handoff_status ∈ {HANDOFF_READY, BLOCK}。
    candidate_id — 候选 ID（透传 promotion_decision.candidate_id）。
    """

    candidate_id: str
    handoff_status: str
    reason: str = ""


class FindingPromotionHandoffBoundary:
    """FindingPromotionHandoffBoundary：finding promotion 交接边界（只建 PromotionHandoffRef）。"""

    __slots__ = ()

    def evaluate(self, promotion_decision: Any) -> PromotionHandoffRef:
        """装配 FindingPromotionDecision → PromotionHandoffRef（finding promotion 交接边界契约）。

        Fail-Closed（A/B/C）：
          - promotion_decision 缺失 → BLOCK。
          - status != PROMOTION_READY → BLOCK。
          - candidate_id 缺失 → BLOCK。
        """
        # A. promotion_decision 缺失 → BLOCK。
        if promotion_decision is None:
            return self._block(_MISSING_DECISION_REASON)
        # B. status != PROMOTION_READY → BLOCK。
        if getattr(promotion_decision, "status", "") != "PROMOTION_READY":
            return self._block(
                f"{_NOT_READY_REASON}: {getattr(promotion_decision, 'status', '')}"
            )
        # C. candidate_id 缺失 → BLOCK。
        candidate_id = str(getattr(promotion_decision, "candidate_id", ""))
        if not candidate_id:
            return self._block(_MISSING_CANDIDATE_ID_REASON)
        # 仅 PROMOTION_READY 通过：只产生交接引用，不既接 PromotionGate / IndependentVerifier、
        # 不创建真实 Finding、不持久化、不进入 Bounty Submission、不触发 Live Canary。
        return PromotionHandoffRef(
            candidate_id=candidate_id,
            handoff_status=HANDOFF_READY,
        )

    @staticmethod
    def _block(reason: str) -> PromotionHandoffRef:
        """Fail-Closed：构造一个 BLOCK 交接引用。"""
        return PromotionHandoffRef(
            candidate_id="",
            handoff_status=HANDOFF_BLOCKED,
            reason=reason,
        )
