# -*- coding: utf-8 -*-
"""
HumanAuthorizationBoundary（Phase 8-D）。

在 PromotionExecutionReceipt 后建立人工授权边界：
PromotionExecutionReceipt → HumanAuthorizationBoundary → HumanAuthorizationDecision。

本阶段只建立授权合同，不执行真实 Promotion。

职责：
  - HumanAuthorizationRequest（frozen）：授权请求（execution_receipt / candidate_id / evidence_ref / authorized / author）。
  - HumanAuthorizationDecision（frozen）：授权决定（candidate_id / status / reason）。
  - HumanAuthorizationBoundary.evaluate(execution_result, authorized）：将 PromotionExecutionReceipt 装配为
    HumanAuthorizationDecision（人工授权边界契约）。

人工授权规则（Fail-Closed）：
  A. execution_receipt 缺失 → BLOCK。
  B. receipt.status != HANDOFF_READY → BLOCK。
  C. 未人工授权（authorized 为 False）→ AUTHORIZATION_BLOCKED。
  D. 已人工授权（authorized 为 True）→ AUTHORIZATION_GRANTED。

关键约束（只建立人工授权合同，禁止自动授权 / 默认 allow / 绕过人工确认）：
  - 不既接 PromotionGate 原语：不 import PromotionGate；不调用 promote() / check_promotable()。
  - 不既接 IndependentVerifier 原语：不 import IndependentVerifier；不调用 verify()。
  - 不创建真实 Finding：不 create Finding()；不 persist()。
  - 不访问 FindingStore：不 import FindingStore。
  - 不既接 findings.models：不 import findings.models / findings 原语。
  - 不既接 EvidenceBinding：不 import EvidenceBinding / canary_evidence_binding。
  - 不提交 bounty：不 import requests/httpx；不引用 submit_bounty。
  - 不访问真实目标：不触网；不触碰真实 Canary。
  - 人工授权为显式信号（authorized 默认 False）；未授权不得进入 Promotion（fail-closed）。
  - candidate_id / evidence_ref 仅透传 execution_receipt 字段，不伪造。
  - status 表示「是否已获人工授权进入现有 Promotion 流水线（真实 PromotionGate/IndependentVerifier）执行真实晋级」，
    但本模块不执行真实晋级。

依赖方向：本模块不 import canary_runtime_boundary / canary_controller / reporting / findings
原语 / PromotionGate / IndependentVerifier / EvidenceBinding / activation gate / execution
executor（避免循环依赖）。仅 duck typing 读取 execution_receipt 字段。

禁止：
  - 调用 PromotionGate.promote() / check_promotable()（不 import PromotionGate）。
  - 调用 IndependentVerifier.verify()（不 import IndependentVerifier）。
  - 创建真实 Finding（不 create Finding()；不 persist()；不访问 FindingStore）。
  - 既接 findings.models（不 import findings.models / findings 原语）。
  - 既接 EvidenceBinding（不 import EvidenceBinding / canary_evidence_binding）。
  - 提交 bounty（不 import requests/httpx；不引用 submit_bounty）。
  - 触碰 gates/* / verifier/*（不 import PromotionGate / IndependentVerifier 原语）。
  - 修改 findings/models.py（不 import findings.models）。
  - 访问真实目标 / 触碰真实 Canary（不触网；不 import activation gate / runtime executor）。
  - 自动授权 / 默认 allow / 绕过人工确认（authorized 默认 False，fail-closed）。
  - 修改入参（execution_receipt；只读 pulling）。
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any

# 授权状态。
AUTHORIZATION_GRANTED = "AUTHORIZATION_GRANTED"
AUTHORIZATION_BLOCKED = "AUTHORIZATION_BLOCKED"
BLOCK = "BLOCK"

# 交接就绪状态常量（透传 execution_receipt.handoff_status）。
HANDOFF_READY_STATUS = "HANDOFF_READY"

# Fail-Closed 原因。
_MISSING_RECEIPT_REASON = "missing promotion execution receipt"
_NOT_HANDOFF_READY_REASON = "promotion execution receipt not ready for handoff"
_NOT_AUTHORIZED_REASON = "human authorization required"


@dataclass(frozen=True)
class HumanAuthorizationRequest:
    """HumanAuthorizationRequest（frozen）：授权请求。

    execution_receipt — 执行交接凭证（PromotionExecutionReceipt）。
    candidate_id — 候选 ID。
    evidence_ref — 证据引用。
    authorized — 人工授权信号（显式 True 才授权；默认 False）。
    author — 授权人。
    """

    execution_receipt: Any
    candidate_id: str = ""
    evidence_ref: str = ""
    authorized: bool = False
    author: str = ""


@dataclass(frozen=True)
class HumanAuthorizationDecision:
    """HumanAuthorizationDecision（frozen）：授权决定。

    status ∈ {AUTHORIZATION_GRANTED, AUTHORIZATION_BLOCKED, BLOCK}。
    candidate_id — 候选 ID（透传 execution_receipt.candidate_id）。
    """

    candidate_id: str
    status: str
    reason: str = ""


class HumanAuthorizationBoundary:
    """HumanAuthorizationBoundary：人工授权边界（只建 HumanAuthorizationDecision）。

    仅判断「是否已获人工授权进入执行交接」：仅 HANDOFF_READY 且显式 authorized 才通过 →
    AUTHORIZATION_GRANTED；其余 Fail-Closed BLOCK / AUTHORIZATION_BLOCKED。
    人工授权为显式信号（authorized 默认 False）；未授权不得进入 Promotion（fail-closed）。
    本阶段不执行真实晋级（不调用 PromotionGate.promote() / IndependentVerifier.verify()）。
    """

    __slots__ = ()

    def evaluate(self, execution_receipt: Any, authorized: bool = False) -> HumanAuthorizationDecision:
        """装配 PromotionExecutionReceipt → HumanAuthorizationDecision（人工授权边界契约）。

        Fail-Closed（A/B/C）：
          - execution_receipt 缺失 → BLOCK。
          - status != HANDOFF_READY → BLOCK。
          - 未人工授权（authorized 为 False）→ AUTHORIZATION_BLOCKED。
        """
        # A. execution_receipt 缺失 → BLOCK。
        if execution_receipt is None:
            return self._block(_MISSING_RECEIPT_REASON)
        # B. receipt.status != HANDOFF_READY → BLOCK。
        if getattr(execution_receipt, "handoff_status", "") != HANDOFF_READY_STATUS:
            return self._block(f"{_NOT_HANDOFF_READY_REASON}: {getattr(execution_receipt, 'handoff_status', '')}")
        # C. 未人工授权 → AUTHORIZATION_BLOCKED（fail-closed；禁止自动授权 / 默认 allow）。
        if not authorized:
            return self._unauthorized(_NOT_AUTHORIZED_REASON)
        # D. 仅 HANDOFF_READY 且已人工授权：只建立人工授权合同，不既接 PromotionGate / IndependentVerifier
        #    原语、不创建真实 Finding、不持久化、不访问 store、不既接 EvidenceBinding、
        #    不提交 bounty、不访问真实目标。
        return HumanAuthorizationDecision(
            candidate_id=str(getattr(execution_receipt, "candidate_id", "")),
            status=AUTHORIZATION_GRANTED,
        )

    @staticmethod
    def _block(reason: str) -> HumanAuthorizationDecision:
        """Fail-Closed：构造一个 BLOCK 授权决定。"""
        return HumanAuthorizationDecision(
            candidate_id="",
            status=BLOCK,
            reason=reason,
        )

    @staticmethod
    def _unauthorized(reason: str) -> HumanAuthorizationDecision:
        """Fail-Closed：构造一个 AUTHORIZATION_BLOCKED 授权决定。"""
        return HumanAuthorizationDecision(
            candidate_id="",
            status=AUTHORIZATION_BLOCKED,
            reason=reason,
        )
