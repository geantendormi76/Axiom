# -*- coding: utf-8 -*-
"""
PromotionPipelineExecutionAdapter（Phase 8-B）。

在 Existing Promotion Pipeline Adapter 之后建立受控执行调用边界：
PromotionPipelineResult → PromotionPipelineExecutionAdapter → PromotionPipelineExecutionResult。

本阶段是真实晋级前的最后一个受控边界：只判断「执行是否允许」（EXECUTION_ALLOWED），
不执行真实晋级（既接 PromotionGate/IndependentVerifier 原语，但不调用 promote()/verify()）。

职责：
  - PromotionPipelineExecutionRequest（frozen）：执行请求（pipeline_result / candidate_id / evidence_ref）。
  - PromotionPipelineExecutionResult（frozen）：执行结果（candidate_id / execution_status / reason）。
  - PromotionPipelineExecutionAdapter.evaluate(pipeline_result）：将 PromotionPipelineResult 装配为
    PromotionPipelineExecutionResult（受控执行调用边界契约）。

受控执行检查规则（Fail-Closed）：
  A. pipeline_result 缺失 → BLOCK。
  B. status != PIPELINE_READY → BLOCK。
  C. 通过 → EXECUTION_ALLOWED（允许进入现有 Promotion 流水线的真实晋级执行）。

关键约束（只建立受控执行调用边界，禁止进入真实晋级处理）：
  - 不既接 PromotionGate 原语：不 import PromotionGate；不调用 promote() / check_promotable()。
  - 不既接 IndependentVerifier 原语：不 import IndependentVerifier；不调用 verify()。
  - 不创建真实 Finding：不 create Finding()；不 persist()。
  - 不访问 FindingStore：不 import FindingStore。
  - 不既接 findings.models：不 import findings.models / findings 原语。
  - 不既接 EvidenceBinding：不 import EvidenceBinding / canary_evidence_binding。
  - 不提交 bounty：不 import requests/httpx；不引用 submit_bounty。
  - 不触碰真实 Canary：不 import canary_activation_gate / canary_runtime_executor。
  - candidate_id / evidence_ref 仅透传 pipeline_result 字段，不伪造。
  - execution_status 表示「允许进入现有 Promotion 流水线（真实 PromotionGate/IndependentVerifier）
    执行真实晋级」，但本模块不执行真实晋级。

依赖方向：本模块不 import canary_runtime_boundary / canary_controller / reporting / findings
原语 / PromotionGate / IndependentVerifier / EvidenceBinding / activation gate / execution
executor（避免循环依赖）。仅 duck typing 读取 pipeline_result 字段。

禁止：
  - 调用 PromotionGate.promote() / check_promotable()（不 import PromotionGate）。
  - 调用 IndependentVerifier.verify()（不 import IndependentVerifier）。
  - 创建真实 Finding（不 create Finding()；不 persist()；不访问 FindingStore）。
  - 既接 findings.models（不 import findings.models / findings 原语）。
  - 既接 EvidenceBinding（不 import EvidenceBinding / canary_evidence_binding）。
  - 提交 bounty（不 import requests/httpx；不引用 submit_bounty）。
  - 触碰 gates/* / verifier/*（不 import PromotionGate / IndependentVerifier 原语）。
  - 修改 findings/models.py（不 import findings.models）。
  - 触碰真实 Canary（不 import activation gate / runtime executor）。
  - 修改入参（pipeline_result；只读 pulling）。
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any

# 执行状态。
EXECUTION_ALLOWED = "EXECUTION_ALLOWED"
EXECUTION_BLOCKED = "BLOCK"

# 流水线就绪状态常量（透传 pipeline_result.pipeline_status）。
PIPELINE_READY_STATUS = "PIPELINE_READY"

# Fail-Closed 原因。
_MISSING_RESULT_REASON = "missing promotion pipeline result"
_NOT_READY_REASON = "promotion pipeline not ready"


@dataclass(frozen=True)
class PromotionPipelineExecutionRequest:
    """PromotionPipelineExecutionRequest（frozen）：执行请求。

    pipeline_result — 流水线结果（PromotionPipelineResult）。
    candidate_id — 候选 ID。
    evidence_ref — 证据引用。
    """

    pipeline_result: Any
    candidate_id: str = ""
    evidence_ref: str = ""


@dataclass(frozen=True)
class PromotionPipelineExecutionResult:
    """PromotionPipelineExecutionResult（frozen）：执行结果。

    execution_status ∈ {EXECUTION_ALLOWED, BLOCK}。
    candidate_id — 候选 ID（透传 pipeline_result.candidate_id）。
    """

    candidate_id: str
    execution_status: str
    reason: str = ""


class PromotionPipelineExecutionAdapter:
    """PromotionPipelineExecutionAdapter：受控执行调用边界（只建 PromotionPipelineExecutionResult）。

    仅判断「执行是否允许」：仅 PIPELINE_READY 通过 → EXECUTION_ALLOWED；其余 Fail-Closed BLOCK。
    本阶段不执行真实晋级（不调用 PromotionGate.promote() / IndependentVerifier.verify()）。
    """

    __slots__ = ()

    def evaluate(self, pipeline_result: Any) -> PromotionPipelineExecutionResult:
        """装配 PromotionPipelineResult → PromotionPipelineExecutionResult（受控执行调用边界契约）。

        Fail-Closed（A/B）：
          - pipeline_result 缺失 → BLOCK。
          - status != PIPELINE_READY → BLOCK。
        """
        # A. pipeline_result 缺失 → BLOCK。
        if pipeline_result is None:
            return self._block(_MISSING_RESULT_REASON)
        # B. status != PIPELINE_READY → BLOCK。
        if getattr(pipeline_result, "pipeline_status", "") != PIPELINE_READY_STATUS:
            return self._block(f"{_NOT_READY_REASON}: {getattr(pipeline_result, 'pipeline_status', '')}")
        # 仅 PIPELINE_READY 通过：只建立受控执行调用边界，不既接 PromotionGate / IndependentVerifier
        # 原语、不创建真实 Finding、不持久化、不访问 store、不既接 EvidenceBinding、
        # 不提交 bounty、不触碰真实 Canary。
        return PromotionPipelineExecutionResult(
            candidate_id=str(getattr(pipeline_result, "candidate_id", "")),
            execution_status=EXECUTION_ALLOWED,
        )

    @staticmethod
    def _block(reason: str) -> PromotionPipelineExecutionResult:
        """Fail-Closed：构造一个 BLOCK 执行结果。"""
        return PromotionPipelineExecutionResult(
            candidate_id="",
            execution_status=EXECUTION_BLOCKED,
            reason=reason,
        )
