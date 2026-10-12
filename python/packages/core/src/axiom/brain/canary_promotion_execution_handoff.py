# -*- coding: utf-8 -*-
"""
PromotionExecutionHandoffBoundary（Phase 8-C）。

在 PromotionPipelineExecutionResult 后建立 Promotion 执行交接凭证边界：
PromotionPipelineExecutionResult → PromotionExecutionHandoffBoundary → PromotionExecutionReceipt。

本阶段不是执行真实 Promotion，只建立进入 Promotion 执行阶段前的 receipt contract。

职责：
  - PromotionExecutionHandoffRequest（frozen）：交接请求（execution_result / candidate_id / evidence_ref）。
  - PromotionExecutionReceipt（frozen）：交接凭证（candidate_id / handoff_status / reason）。
  - PromotionExecutionHandoffBoundary.evaluate(execution_result）：将 PromotionPipelineExecutionResult 装配为
    PromotionExecutionReceipt（Promotion 执行交接凭证边界契约）。

交接凭证规则（Fail-Closed）：
  A. execution_result 缺失 → BLOCK。
  B. status != EXECUTION_ALLOWED → BLOCK。
  C. 通过 → HANDOFF_READY（允许进入现有 Promotion 流水线的真实执行交接）。

关键约束（只建立进入执行阶段前的 receipt contract，禁止进入真实 Promotion 处理）：
  - 不既接 PromotionGate 原语：不 import PromotionGate；不调用 promote() / check_promotable()。
  - 不既接 IndependentVerifier 原语：不 import IndependentVerifier；不调用 verify()。
  - 不创建真实 Finding：不 create Finding()；不 persist()。
  - 不访问 FindingStore：不 import FindingStore。
  - 不既接 findings.models：不 import findings.models / findings 原语。
  - 不既接 EvidenceBinding：不 import EvidenceBinding / canary_evidence_binding。
  - 不提交 bounty：不 import requests/httpx；不引用 submit_bounty。
  - 不访问真实目标：不触网；不触碰真实 Canary。
  - candidate_id / evidence_ref 仅透传 execution_result 字段，不伪造。
  - handoff_status 表示「允许进入现有 Promotion 流水线（真实 PromotionGate/IndependentVerifier）执行真实晋级」，
    但本模块不执行真实晋级。

依赖方向：本模块不 import canary_runtime_boundary / canary_controller / reporting / findings
原语 / PromotionGate / IndependentVerifier / EvidenceBinding / activation gate / execution
executor（避免循环依赖）。仅 duck typing 读取 execution_result 字段。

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
  - 修改入参（execution_result；只读 pulling）。
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any

# 交接状态。
HANDOFF_READY = "HANDOFF_READY"
HANDOFF_BLOCKED = "BLOCK"

# 执行允许状态常量（透传 execution_result.execution_status）。
EXECUTION_ALLOWED_STATUS = "EXECUTION_ALLOWED"

# Fail-Closed 原因。
_MISSING_RESULT_REASON = "missing promotion execution result"
_NOT_ALLOWED_REASON = "promotion execution not allowed"


@dataclass(frozen=True)
class PromotionExecutionHandoffRequest:
    """PromotionExecutionHandoffRequest（frozen）：交接请求。

    execution_result — 执行结果（PromotionPipelineExecutionResult）。
    candidate_id — 候选 ID。
    evidence_ref — 证据引用。
    """

    execution_result: Any
    candidate_id: str = ""
    evidence_ref: str = ""


@dataclass(frozen=True)
class PromotionExecutionReceipt:
    """PromotionExecutionReceipt（frozen）：交接凭证。

    handoff_status ∈ {HANDOFF_READY, BLOCK}。
    candidate_id — 候选 ID（透传 execution_result.candidate_id）。
    """

    candidate_id: str
    handoff_status: str
    reason: str = ""


class PromotionExecutionHandoffBoundary:
    """PromotionExecutionHandoffBoundary：Promotion 执行交接凭证边界（只建 PromotionExecutionReceipt）。

    仅判断「是否允许进入执行交接」：仅 EXECUTION_ALLOWED 通过 → HANDOFF_READY；其余 Fail-Closed BLOCK。
    本阶段不执行真实晋级（不调用 PromotionGate.promote() / IndependentVerifier.verify()）。
    """

    __slots__ = ()

    def evaluate(self, execution_result: Any) -> PromotionExecutionReceipt:
        """装配 PromotionPipelineExecutionResult → PromotionExecutionReceipt（Promotion 执行交接凭证边界契约）。

        Fail-Closed（A/B）：
          - execution_result 缺失 → BLOCK。
          - status != EXECUTION_ALLOWED → BLOCK。
        """
        # A. execution_result 缺失 → BLOCK。
        if execution_result is None:
            return self._block(_MISSING_RESULT_REASON)
        # B. status != EXECUTION_ALLOWED → BLOCK。
        if getattr(execution_result, "execution_status", "") != EXECUTION_ALLOWED_STATUS:
            return self._block(f"{_NOT_ALLOWED_REASON}: {getattr(execution_result, 'execution_status', '')}")
        # 仅 EXECUTION_ALLOWED 通过：只建立进入执行阶段前的 receipt contract，不既接 PromotionGate /
        # IndependentVerifier 原语、不创建真实 Finding、不持久化、不访问 store、不既接 EvidenceBinding、
        # 不提交 bounty、不访问真实目标。
        return PromotionExecutionReceipt(
            candidate_id=str(getattr(execution_result, "candidate_id", "")),
            handoff_status=HANDOFF_READY,
        )

    @staticmethod
    def _block(reason: str) -> PromotionExecutionReceipt:
        """Fail-Closed：构造一个 BLOCK 交接凭证。"""
        return PromotionExecutionReceipt(
            candidate_id="",
            handoff_status=HANDOFF_BLOCKED,
            reason=reason,
        )
