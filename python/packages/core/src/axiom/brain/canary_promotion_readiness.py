# -*- coding: utf-8 -*-
"""
PromotionReadinessValidator（AT156-165）。

建立 Promotion Readiness Boundary：PromotionHandoffRef → PromotionReadinessValidator →
PromotionReadinessReceipt。

此模块只是就绪性校验边界（readiness boundary），不实现 verifier / gate / finding creation / promotion。

职责：
  - PromotionReadinessRequest（frozen）：就绪性请求（handoff_ref / candidate_id / evidence_ref）。
  - PromotionReadinessReceipt（frozen）：就绪性收据（candidate_id / status / reason）。
  - PromotionReadinessValidator.validate(handoff_ref）：将 PromotionHandoffRef 装配为
    PromotionReadinessReceipt（promotion readiness 就绪性校验边界契约）。

就绪性检查规则（Fail-Closed）：
  A. handoff_ref 缺失 → BLOCK。
  B. handoff_status != READY_FOR_EXISTING_PROMOTION_PIPELINE → BLOCK。
  C. candidate_id 缺失 → BLOCK。
  D. 通过 → PROMOTION_READY（READY_FOR_PROMOTION_PIPELINE）。

关键约束（只建立就绪性收据，禁止进入真实晋级处理）：
  - 不既接 PromotionGate：不 import PromotionGate；不调用 promote() / check_promotable()。
  - 不既接 IndependentVerifier：不 import IndependentVerifier；不调用 verify()。
  - 不创建真实 Finding：不 create Finding()；不 persist()。
  - 不既接 findings.models：不 import findings.models / findings 原语。
  - 不既接 EvidenceBinding：不 import EvidenceBinding / canary_evidence_binding。
  - 不进入 Bounty Submission：不 import requests/httpx；不引用 submit_bounty。
  - 不读取 filesystem：不 import os/json/Path；不打开任何文件。
  - 不触发 real canary：不 import canary_activation_gate / canary_runtime_executor。
  - candidate_id / evidence_ref 仅透传 handoff_ref 字段，不伪造。
  - status 表示「具备进入现有 Promotion 流水线（真实 PromotionGate/IndependentVerifier）的条件」，
    但本模块不执行真实晋级。

依赖方向：本模块不 import canary_runtime_boundary / canary_controller / reporting / findings
原语 / PromotionGate / IndependentVerifier / EvidenceBinding / activation gate / execution
executor（避免循环依赖）。仅 duck typing 读取 handoff_ref 字段。

禁止：
  - 调用 PromotionGate.promote() / check_promotable()（不 import PromotionGate）。
  - 调用 IndependentVerifier.verify()（不 import IndependentVerifier）。
  - 创建真实 Finding（不 create Finding()；不 persist()）。
  - 既接 findings.models（不 import findings.models / findings 原语）。
  - 既接 EvidenceBinding（不 import EvidenceBinding / canary_evidence_binding）。
  - 进入 Bounty Submission（不 import requests/httpx；不引用 submit_bounty）。
  - 读取 filesystem（不 import os/json/Path；不打开任何文件）。
  - 触发 real canary（不 import activation gate / runtime executor）。
  - 修改入参（handoff_ref；只读 pulling）。
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Optional

# 就绪性状态。
PROMOTION_READY = "READY_FOR_PROMOTION_PIPELINE"
PROMOTION_BLOCKED = "BLOCK"

# 就绪性检查状态常量（透传 handoff_ref.handoff_status）。
HANDOFF_READY_STATUS = "READY_FOR_EXISTING_PROMOTION_PIPELINE"

# Fail-Closed 原因。
_MISSING_HANDOFF_REASON = "missing promotion handoff ref"
_NOT_READY_REASON = "promotion handoff not ready"
_MISSING_CANDIDATE_ID_REASON = "missing candidate_id"


@dataclass(frozen=True)
class PromotionReadinessRequest:
    """PromotionReadinessRequest（frozen）：就绪性请求。

    handoff_ref — 晋级交接引用（PromotionHandoffRef）。
    candidate_id — 候选 ID。
    evidence_ref — 证据引用。
    """

    handoff_ref: Any
    candidate_id: str = ""
    evidence_ref: str = ""


@dataclass(frozen=True)
class PromotionReadinessReceipt:
    """PromotionReadinessReceipt（frozen）：就绪性收据。

    status ∈ {PROMOTION_READY, BLOCK}。
    candidate_id — 候选 ID（透传 handoff_ref.candidate_id）。
    """

    candidate_id: str
    status: str
    reason: str = ""


class PromotionReadinessValidator:
    """PromotionReadinessValidator：promotion readiness 就绪性校验边界（只建 PromotionReadinessReceipt）。"""

    __slots__ = ()

    def validate(self, handoff_ref: Any) -> PromotionReadinessReceipt:
        """装配 PromotionHandoffRef → PromotionReadinessReceipt（promotion readiness 就绪性校验边界契约）。

        Fail-Closed（A/B/C）：
          - handoff_ref 缺失 → BLOCK。
          - handoff_status != READY_FOR_EXISTING_PROMOTION_PIPELINE → BLOCK。
          - candidate_id 缺失 → BLOCK。
        """
        # A. handoff_ref 缺失 → BLOCK。
        if handoff_ref is None:
            return self._block(_MISSING_HANDOFF_REASON)
        # B. handoff_status != READY_FOR_EXISTING_PROMOTION_PIPELINE → BLOCK。
        if getattr(handoff_ref, "handoff_status", "") != HANDOFF_READY_STATUS:
            return self._block(
                f"{_NOT_READY_REASON}: {getattr(handoff_ref, 'handoff_status', '')}"
            )
        # C. candidate_id 缺失 → BLOCK。
        candidate_id = str(getattr(handoff_ref, "candidate_id", ""))
        if not candidate_id:
            return self._block(_MISSING_CANDIDATE_ID_REASON)
        # 仅 READY_FOR_EXISTING_PROMOTION_PIPELINE 通过：只建立就绪性收据，不既接 PromotionGate /
        # IndependentVerifier、不创建真实 Finding、不持久化、不既接 EvidenceBinding、
        # 不进入 Bounty Submission、不触发 real canary。
        return PromotionReadinessReceipt(
            candidate_id=candidate_id,
            status=PROMOTION_READY,
        )

    @staticmethod
    def _block(reason: str) -> PromotionReadinessReceipt:
        """Fail-Closed：构造一个 BLOCK 就绪性收据。"""
        return PromotionReadinessReceipt(
            candidate_id="",
            status=PROMOTION_BLOCKED,
            reason=reason,
        )
