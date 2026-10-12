# -*- coding: utf-8 -*-
"""
RealPromotionExecutionExecutor（Phase 9-A）。

在 Phase 8-E RealPromotionExecutionResult 与现有 PromotionGate.promote() 之间建立真实执行调用层：
HumanAuthorizationDecision → RealPromotionExecutionExecutor → PromotionGate.promote() → Finding。

本阶段是第一个真正调用 PromotionGate.promote() 并经由其创建 Finding 的边界。

职责：
  - RealPromotionExecutionRequest（frozen）：执行请求（authorization_decision / candidate_id / evidence_ref）。
  - RealPromotionExecutionReceipt（frozen）：执行回执（candidate_id / execution_status / finding / reason）。
  - RealPromotionExecutionExecutor.execute(authorization_decision）：将 HumanAuthorizationDecision 装配为
    RealPromotionExecutionReceipt（真实执行调用边界契约）。

真实执行调用规则（Fail-Closed）：
  A. authorization_decision 缺失 → BLOCK。
  B. status != AUTHORIZATION_GRANTED → BLOCK。
  C. PromotionGate 引用缺失（duck typing）→ BLOCK。
  D. PromotionGate.promote() 返回 None（reject）→ BLOCK。
  E. PromotionGate.promote() 返回 Finding（accept）→ EXECUTION_ACCEPTED（透传 gate 创建的引用）。

关键约束（仅建立最小执行调用层，禁止进入真实晋级处理）：
  - PromotionGate 作为唯一 Finding 晋级入口：仅通过注入的 promotion_gate 引用调用 promote()，
    不复制 PromotionGate/check_promotable 逻辑、不绕过 gate、不直接创建 Finding（Finding 由 gate 创建）。
  - 不既接 IndependentVerifier 原语：不 import IndependentVerifier；不调用 verify()。
  - 不既接 findings.models：不 import findings.models / findings 原语。
  - 不既接 EvidenceBinding：不 import EvidenceBinding / canary_evidence_binding。
  - 不访问 Bounty Submission：不 import requests/httpx；不引用 submit_bounty。
  - 不触碰 Live Canary：不 import canary_activation_gate / canary_runtime_executor。
  - candidate_id / evidence_ref 仅透传 authorization_decision 字段，不伪造。
  - finding 字段为 gate 创建的真实 Finding 引用（executor 不创建，只透传）。

依赖方向：本模块不 import canary_runtime_boundary / canary_controller / reporting / findings
原语 / PromotionGate / IndependentVerifier / EvidenceBinding / activation gate / execution
executor（避免循环依赖）。仅 duck typing 读取 authorization_decision 字段与注入的 gate 引用。

禁止：
  - 调用 PromotionGate.check_promotable()（不复制 gate 逻辑；仅调用 promote()）。
  - 调用 IndependentVerifier.verify()（不 import IndependentVerifier）。
  - 直接创建 Finding（不 create Finding()；不 persist()；不访问 FindingStore）。
  - 既接 findings.models（不 import findings.models / findings 原语）。
  - 既接 EvidenceBinding（不 import EvidenceBinding / canary_evidence_binding）。
  - 访问 Bounty Submission（不 import requests/httpx；不引用 submit_bounty）。
  - 触碰 Live Canary（不 import activation gate / runtime executor）。
  - 绕过 PromotionGate（所有晋级跃迁仅经 gate.promote()）。
  - 修改入参（authorization_decision；只读 pulling）。
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Optional

# 真实执行状态。
EXECUTION_ACCEPTED = "EXECUTION_ACCEPTED"
EXECUTION_BLOCKED = "BLOCK"

# 授权就绪状态常量（透传 authorization_decision.status）。
AUTHORIZATION_GRANTED_STATUS = "AUTHORIZATION_GRANTED"

# Fail-Closed 原因。
_MISSING_AUTHORIZATION_REASON = "missing human authorization decision"
_NOT_GRANTED_REASON = "human authorization not granted"
_GATE_MISSING_REASON = "existing PromotionGate unavailable"
_GATE_REJECT_REASON = "existing PromotionGate rejected promotion"


@dataclass(frozen=True)
class RealPromotionExecutionRequest:
    """RealPromotionExecutionRequest（frozen）：执行请求。

    authorization_decision — 授权决定（HumanAuthorizationDecision）。
    candidate_id — 候选 ID。
    evidence_ref — 证据引用。
    """

    authorization_decision: Any
    candidate_id: str = ""
    evidence_ref: str = ""


@dataclass(frozen=True)
class RealPromotionExecutionReceipt:
    """RealPromotionExecutionReceipt（frozen）：执行回执。

    execution_status ∈ {EXECUTION_ACCEPTED, BLOCK}。
    candidate_id — 候选 ID（透传 authorization_decision.candidate_id）。
    finding — gate 创建的真实 Finding 引用（executor 不创建，只透传）。
    """

    candidate_id: str
    execution_status: str
    finding: Any
    reason: str = ""


class RealPromotionExecutionExecutor:
    """RealPromotionExecutionExecutor：真实执行调用边界（只建 RealPromotionExecutionReceipt）。

    仅调用现有 PromotionGate.promote()（唯一 Finding 晋级入口）：仅 AUTHORIZATION_GRANTED 且注入的
    PromotionGate 引用可用、gate 接受（返回 Finding）→ EXECUTION_ACCEPTED；其余 Fail-Closed BLOCK。

    PromotionGate 仅通过依赖注入（promotion_gate 参数）引用（duck typing），不复制 gate 逻辑、
    不直接创建 Finding（Finding 由 gate.promote() 创建，executor 只透传引用）。
    """

    __slots__ = ("_promotion_gate",)

    def __init__(self, promotion_gate: Optional[Any] = None) -> None:
        # PromotionGate 仅通过依赖注入引用（duck typing），不 import PromotionGate 原语。
        self._promotion_gate = promotion_gate

    def execute(self, authorization_decision: Any) -> RealPromotionExecutionReceipt:
        """装配 HumanAuthorizationDecision → RealPromotionExecutionReceipt（真实执行调用边界契约）。

        Fail-Closed（A/B/C/D）：
          - authorization_decision 缺失 → BLOCK。
          - status != AUTHORIZATION_GRANTED → BLOCK。
          - PromotionGate 引用缺失（duck typing）→ BLOCK。
          - PromotionGate.promote() 返回 None（reject）→ BLOCK。
        """
        # A. authorization_decision 缺失 → BLOCK。
        if authorization_decision is None:
            return self._block(_MISSING_AUTHORIZATION_REASON)
        # B. status != AUTHORIZATION_GRANTED → BLOCK。
        if getattr(authorization_decision, "status", "") != AUTHORIZATION_GRANTED_STATUS:
            return self._block(f"{_NOT_GRANTED_REASON}: {getattr(authorization_decision, 'status', '')}")
        # C. PromotionGate 引用缺失（duck typing）→ BLOCK。
        if self._promotion_gate is None:
            return self._block(_GATE_MISSING_REASON)
        # D/E. 仅经 PromotionGate.promote() 晋级（唯一入口）：gate 接受则返回 Finding，拒绝则返回 None。
        finding = self._promotion_gate.promote(authorization_decision)
        if finding is None:
            return self._block(_GATE_REJECT_REASON)
        # 仅 AUTHORIZATION_GRANTED 且 gate accept：只透传 gate 创建的真实 Finding 引用，
        # 不创建、不持久化、不访问 store、不既接 IndependentVerifier / findings / EvidenceBinding、
        # 不访问 Bounty Submission、不触碰 Live Canary、不复制 gate 逻辑。
        return RealPromotionExecutionReceipt(
            candidate_id=str(getattr(authorization_decision, "candidate_id", "")),
            execution_status=EXECUTION_ACCEPTED,
            finding=finding,
        )

    @staticmethod
    def _block(reason: str) -> RealPromotionExecutionReceipt:
        """Fail-Closed：构造一个 BLOCK 执行回执。"""
        return RealPromotionExecutionReceipt(
            candidate_id="",
            execution_status=EXECUTION_BLOCKED,
            finding=None,
            reason=reason,
        )
