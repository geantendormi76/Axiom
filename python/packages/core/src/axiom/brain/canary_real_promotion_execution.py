# -*- coding: utf-8 -*-
"""
RealPromotionExecutionAdapter（Phase 8-E）。

建立 HumanAuthorizationDecision 与现有 PromotionGate.promote() 之间最小的连接层：
HumanAuthorizationDecision → RealPromotionExecutionAdapter → RealPromotionExecutionResult。

本阶段只建立真实晋级前的就绪连接契约，不执行真实晋级、不创建真实 Finding。

职责：
  - RealPromotionExecutionRequest（frozen）：执行请求（authorization_decision / candidate_id / evidence_ref）。
  - RealPromotionExecutionResult（frozen）：执行结果（candidate_id / execution_status / reason）。
  - RealPromotionExecutionAdapter.evaluate(authorization_decision）：将 HumanAuthorizationDecision 装配为
    RealPromotionExecutionResult（真实晋级连接边界契约）。

真实晋级就绪检查规则（Fail-Closed）：
  A. authorization_decision 缺失 → BLOCK。
  B. status != AUTHORIZATION_GRANTED → BLOCK。
  C. PromotionGate 引用缺失（duck typing）→ BLOCK。
  D. 已授权 + gate 可用 → PROMOTION_EXECUTION_READY（允许进入现有 PromotionGate 的真实晋级执行）。

关键约束（只建立最小连接层，禁止进入真实晋级处理）：
  - 不既接 PromotionGate 原语：不 import PromotionGate；不调用 promote() / check_promotable()。
    PromotionGate 仅通过依赖注入（promotion_gate 参数）引用，不复制任何晋级逻辑。
  - 不既接 IndependentVerifier 原语：不 import IndependentVerifier；不调用 verify()。
  - 不创建真实 Finding：不 create Finding()；不 persist()。
  - 不访问 FindingStore：不 import FindingStore。
  - 不既接 findings.models：不 import findings.models / findings 原语。
  - 不既接 EvidenceBinding：不 import EvidenceBinding / canary_evidence_binding。
  - 不提交 bounty：不 import requests/httpx；不引用 submit_bounty。
  - 不访问真实目标：不触网；不触碰真实 Canary。
  - candidate_id / evidence_ref 仅透传 authorization_decision 字段，不伪造。
  - execution_status 表示「允许进入现有 PromotionGate 执行真实晋级」，但本模块不调用 promote()、
    不复制晋级逻辑、不执行真实晋级。

依赖方向：本模块不 import canary_runtime_boundary / canary_controller / reporting / findings
原语 / PromotionGate / IndependentVerifier / EvidenceBinding / activation gate / execution
executor（避免循环依赖）。仅 duck typing 读取 authorization_decision 字段与注入的 gate 引用。

禁止：
  - 调用 PromotionGate.promote() / check_promotable()（不 import PromotionGate；仅注入引用）。
  - 调用 IndependentVerifier.verify()（不 import IndependentVerifier）。
  - 创建真实 Finding（不 create Finding()；不 persist()；不访问 FindingStore）。
  - 既接 findings.models（不 import findings.models / findings 原语）。
  - 既接 EvidenceBinding（不 import EvidenceBinding / canary_evidence_binding）。
  - 调用 bounty API（不 import requests/httpx；不引用 submit_bounty）。
  - 触碰真实 Canary / 访问真实目标（不触网；不 import activation gate / runtime executor）。
  - 复制晋级逻辑 / 验证逻辑（不既接 PromotionGate / IndependentVerifier 原语）。
  - 修改入参（authorization_decision；只读 pulling）。
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Optional

# 真实晋级执行状态。
PROMOTION_EXECUTION_READY = "PROMOTION_EXECUTION_READY"
PROMOTION_EXECUTION_BLOCKED = "BLOCK"

# 授权就绪状态常量（透传 authorization_decision.status）。
AUTHORIZATION_GRANTED_STATUS = "AUTHORIZATION_GRANTED"

# Fail-Closed 原因。
_MISSING_AUTHORIZATION_REASON = "missing human authorization decision"
_NOT_GRANTED_REASON = "human authorization not granted"
_GATE_UNAVAILABLE_REASON = "existing PromotionGate unavailable"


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
class RealPromotionExecutionResult:
    """RealPromotionExecutionResult（frozen）：执行结果。

    execution_status ∈ {PROMOTION_EXECUTION_READY, BLOCK}。
    candidate_id — 候选 ID（透传 authorization_decision.candidate_id）。
    """

    candidate_id: str
    execution_status: str
    reason: str = ""


class RealPromotionExecutionAdapter:
    """RealPromotionExecutionAdapter：真实晋级连接边界（只建 RealPromotionExecutionResult）。

    仅检查「是否允许进入现有 PromotionGate 的真实晋级执行」：仅 AUTHORIZATION_GRANTED 且注入的
    PromotionGate 引用可用 → PROMOTION_EXECUTION_READY；其余 Fail-Closed BLOCK。

    PromotionGate 仅通过依赖注入（promotion_gate 参数）引用（duck typing），不复制任何晋级逻辑、
    不调用 promote()。
    """

    __slots__ = ("_promotion_gate",)

    def __init__(self, promotion_gate: Optional[Any] = None) -> None:
        # PromotionGate 仅通过依赖注入引用（duck typing），不 import PromotionGate 原语。
        self._promotion_gate = promotion_gate

    def evaluate(self, authorization_decision: Any) -> RealPromotionExecutionResult:
        """装配 HumanAuthorizationDecision → RealPromotionExecutionResult（真实晋级连接边界契约）。

        Fail-Closed（A/B/C）：
          - authorization_decision 缺失 → BLOCK。
          - status != AUTHORIZATION_GRANTED → BLOCK。
          - PromotionGate 引用缺失（duck typing）→ BLOCK。
        """
        # A. authorization_decision 缺失 → BLOCK。
        if authorization_decision is None:
            return self._block(_MISSING_AUTHORIZATION_REASON)
        # B. status != AUTHORIZATION_GRANTED → BLOCK。
        if getattr(authorization_decision, "status", "") != AUTHORIZATION_GRANTED_STATUS:
            return self._block(f"{_NOT_GRANTED_REASON}: {getattr(authorization_decision, 'status', '')}")
        # C. PromotionGate 引用缺失（duck typing）→ BLOCK。
        if self._promotion_gate is None:
            return self._block(_GATE_UNAVAILABLE_REASON)
        # D. 仅 AUTHORIZATION_GRANTED 且 gate 可用：只建立最小连接层，不既接 PromotionGate /
        #    IndependentVerifier 原语、不创建真实 Finding、不持久化、不访问 store、
        #    不既接 EvidenceBinding、不调用 bounty API、不访问真实目标、不复制晋级/验证逻辑。
        return RealPromotionExecutionResult(
            candidate_id=str(getattr(authorization_decision, "candidate_id", "")),
            execution_status=PROMOTION_EXECUTION_READY,
        )

    @staticmethod
    def _block(reason: str) -> RealPromotionExecutionResult:
        """Fail-Closed：构造一个 BLOCK 执行结果。"""
        return RealPromotionExecutionResult(
            candidate_id="",
            execution_status=PROMOTION_EXECUTION_BLOCKED,
            reason=reason,
        )
