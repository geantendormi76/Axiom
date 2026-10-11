# -*- coding: utf-8 -*-
"""
PromotionPipelineAdapter（Phase 8-A）。

建立 PromotionReadinessReceipt → Existing Promotion Pipeline 的最小连接层：
PromotionReadinessReceipt → PromotionPipelineAdapter → PromotionPipelineResult。

本阶段只建立连接契约，不调用 PromotionGate.promote()，不调用 IndependentVerifier.verify()。

职责：
  - PromotionPipelineRequest（frozen）：流水线请求（receipt / candidate_id / evidence_ref）。
  - PromotionPipelineResult（frozen）：流水线结果（candidate_id / pipeline_status / reason）。
  - PromotionPipelineAdapter.evaluate(receipt）：将 PromotionReadinessReceipt 装配为
    PromotionPipelineResult（existing promotion pipeline 连接边界契约）。

连接检查规则（Fail-Closed）：
  A. receipt 缺失 → BLOCK。
  B. status != READY_FOR_PROMOTION_PIPELINE → BLOCK。
  C. 只检查依赖存在（duck typing）：
     - promotion_gate 引用缺失 OR independent_verifier 引用缺失 → PIPELINE_UNAVAILABLE。
     - 两者均存在 → PIPELINE_READY。

关键约束（只建立连接契约，禁止进入真实晋级处理）：
  - 不既接 PromotionGate 原语：不 import PromotionGate；不调用 promote() / check_promotable()。
  - 不既接 IndependentVerifier 原语：不 import IndependentVerifier；不调用 verify()。
  - 不创建真实 Finding：不 create Finding()；不 persist()。
  - 不既接 findings.models：不 import findings.models / findings 原语。
  - 不既接 EvidenceBinding：不 import EvidenceBinding / canary_evidence_binding。
  - 不进入 Bounty Submission：不 import requests/httpx；不引用 submit_bounty。
  - 不读取 filesystem：不 import os/json/Path；不打开任何文件。
  - 不触碰真实 Canary：不 import canary_activation_gate / canary_runtime_executor。
  - candidate_id / evidence_ref 仅透传 receipt 字段，不伪造。
  - pipeline_status 表示「现有 Promotion 流水线（真实 PromotionGate/IndependentVerifier）是否可连接」，
    但本模块不执行真实晋级。

依赖方向：本模块不 import canary_runtime_boundary / canary_controller / reporting / findings
原语 / PromotionGate / IndependentVerifier / EvidenceBinding / activation gate / execution
executor（避免循环依赖）。仅 duck typing 读取 receipt 字段与注入的依赖引用。

禁止：
  - 调用 PromotionGate.promote() / check_promotable()（不 import PromotionGate）。
  - 调用 IndependentVerifier.verify()（不 import IndependentVerifier）。
  - 创建真实 Finding（不 create Finding()；不 persist()）。
  - 既接 findings.models（不 import findings.models / findings 原语）。
  - 既接 EvidenceBinding（不 import EvidenceBinding / canary_evidence_binding）。
  - 调用 bounty API（不 import requests/httpx；不引用 submit_bounty）。
  - 读取 filesystem（不 import os/json/Path；不打开任何文件）。
  - 触碰真实 Canary（不 import activation gate / runtime executor）。
  - 修改入参（receipt；只读 pulling）。
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Optional

# 流水线状态。
PIPELINE_READY = "PIPELINE_READY"
PIPELINE_UNAVAILABLE = "PIPELINE_UNAVAILABLE"
PIPELINE_BLOCKED = "BLOCK"

# 就绪性检查状态常量（透传 receipt.status）。
PROMOTION_READY_STATUS = "READY_FOR_PROMOTION_PIPELINE"

# Fail-Closed 原因。
_MISSING_RECEIPT_REASON = "missing promotion readiness receipt"
_NOT_READY_REASON = "readiness receipt not ready"
_MISSING_DEPENDENCY_REASON = "promotion pipeline dependency unavailable"


@dataclass(frozen=True)
class PromotionPipelineRequest:
    """PromotionPipelineRequest（frozen）：流水线请求。

    receipt — 就绪性收据（PromotionReadinessReceipt）。
    candidate_id — 候选 ID。
    evidence_ref — 证据引用。
    """

    receipt: Any
    candidate_id: str = ""
    evidence_ref: str = ""


@dataclass(frozen=True)
class PromotionPipelineResult:
    """PromotionPipelineResult（frozen）：流水线结果。

    pipeline_status ∈ {PIPELINE_READY, PIPELINE_UNAVAILABLE, BLOCK}。
    candidate_id — 候选 ID（透传 receipt.candidate_id）。
    """

    candidate_id: str
    pipeline_status: str
    reason: str = ""


class PromotionPipelineAdapter:
    """PromotionPipelineAdapter：existing promotion pipeline 连接边界（只建 PromotionPipelineResult）。

    仅检查依赖引用是否存在（duck typing），不既接 PromotionGate/IndependentVerifier 原语，
    不执行真实晋级（不调用 promote()/verify()）。须显式注入 promotion_gate / independent_verifier
    引用；任一缺失 → Fail-Closed PIPELINE_UNAVAILABLE。
    """

    __slots__ = ("_promotion_gate", "_independent_verifier")

    def __init__(
        self,
        promotion_gate: Optional[Any] = None,
        independent_verifier: Optional[Any] = None,
    ) -> None:
        self._promotion_gate = promotion_gate
        self._independent_verifier = independent_verifier

    def evaluate(self, receipt: Any) -> PromotionPipelineResult:
        """装配 PromotionReadinessReceipt → PromotionPipelineResult（existing promotion pipeline
        连接边界契约）。

        Fail-Closed（A/B/C）：
          - receipt 缺失 → BLOCK。
          - status != READY_FOR_PROMOTION_PIPELINE → BLOCK。
          - promotion_gate / independent_verifier 引用缺失 → PIPELINE_UNAVAILABLE。
        """
        # A. receipt 缺失 → BLOCK。
        if receipt is None:
            return self._block(_MISSING_RECEIPT_REASON)
        # B. status != READY_FOR_PROMOTION_PIPELINE → BLOCK。
        if getattr(receipt, "status", "") != PROMOTION_READY_STATUS:
            return self._block(f"{_NOT_READY_REASON}: {getattr(receipt, 'status', '')}")
        # C. 只检查依赖存在（duck typing）：任一引用缺失 → PIPELINE_UNAVAILABLE。
        if self._promotion_gate is None or self._independent_verifier is None:
            return self._unavailable(_MISSING_DEPENDENCY_REASON)
        # 仅 READY_FOR_PROMOTION_PIPELINE 且依赖均存在：只建立连接契约，不既接 PromotionGate /
        # IndependentVerifier 原语、不创建真实 Finding、不持久化、不既接 EvidenceBinding、
        # 不调用 bounty API、不触碰真实 Canary。
        return PromotionPipelineResult(
            candidate_id=str(getattr(receipt, "candidate_id", "")),
            pipeline_status=PIPELINE_READY,
        )

    @staticmethod
    def _block(reason: str) -> PromotionPipelineResult:
        """Fail-Closed：构造一个 BLOCK 流水线结果。"""
        return PromotionPipelineResult(
            candidate_id="",
            pipeline_status=PIPELINE_BLOCKED,
            reason=reason,
        )

    @staticmethod
    def _unavailable(reason: str) -> PromotionPipelineResult:
        """Fail-Closed：构造一个 PIPELINE_UNAVAILABLE 流水线结果。"""
        return PromotionPipelineResult(
            candidate_id="",
            pipeline_status=PIPELINE_UNAVAILABLE,
            reason=reason,
        )
