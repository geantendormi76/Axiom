# -*- coding: utf-8 -*-
"""
EvidenceFinalizationBoundary（AT106-115）。

建立 ExecutionOutcome → EvidenceFinalizer 的 Evidence Finalization Boundary Contract。
建立 ExecutionOutcomeRecord → EvidenceFinalizer → EvidenceFinalizationRecord。

职责：
  - EvidenceFinalizationRequest（frozen）：最终化请求（execution_outcome_ref / created_at）。
  - EvidenceFinalizationRecord（frozen）：最终化记录（execution_id / evidence_anchor / status /
    reason / created_at / outcome_id）。
  - EvidenceFinalizer.finalize(source)：将 ExecutionOutcomeRecord 装配为
    EvidenceFinalizationRecord（证据最终化边界契约）。

最终化检查规则（Fail-Closed）：
  1. outcome 存在 → 否则 BLOCK。
  2. status == OUTCOME_READY → 否则 BLOCK。
  3. execution_id 存在 → 否则 BLOCK。
  4. evidence_ref 可绑定 → evidence_anchor = execution_id（execution_id 存在即可绑定）。

关键约束（只建立证据最终化边界，禁止进入真实证据处理）：
  - 仅装配 EvidenceFinalizationRecord（「证据是否就绪」的记录），不触发真实证据处理。
  - 不修改已有 evidence binding/finalizer 原语（不 import EvidenceBinding / EvidenceFinalizer）。
  - 不生成 Finding（不 import findings models）。
  - 不提交 bounty（不 import requests/httpx；不引用 submit_bounty）。
  - 不修改入参（execution_outcome；只读 pulling；frozen 输入天然不可变）。
  - execution_id / evidence_anchor / created_at 仅透传 outcome/request 字段，不伪造。

依赖方向：本模块不 import canary_runtime_boundary / canary_controller / reporting / evidence
binding / findings 原语 / execution adapter / execution runner adapter（避免循环依赖）。仅 duck
typing 读取 source 字段（接受 ExecutionOutcomeRecord 或 EvidenceFinalizationRequest）。

禁止：
  - 读取 configs/local/authorized_canary.json（不 import os/json/Path；不打开任何文件）。
  - 调用 Runner（不 import run_targeted_audit；不调用 execute/run/launch）。
  - 触网（不 import requests/httpx/socket/urllib）。
  - 修改 evidence binding（不 import evidence binding/finalizer）。
  - 创建 Finding（不 import findings models）。
  - 自动提交 bounty。
  - 修改入参（execution_outcome；只读 pulling）。
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Optional

# 证据最终化状态。
EVIDENCE_READY = "EVIDENCE_READY"
EVIDENCE_BLOCKED = "BLOCK"

# Fail-Closed 原因。
_MISSING_OUTCOME_REASON = "missing outcome"
_NOT_READY_REASON = "outcome not ready"
_MISSING_EXECUTION_ID_REASON = "missing execution_id"


@dataclass(frozen=True)
class EvidenceFinalizationRequest:
    """EvidenceFinalizationRequest（frozen）：证据最终化请求。

    execution_outcome_ref — 执行结果记录（ExecutionOutcomeRecord）。
    created_at — 创建时间。
    """

    execution_outcome_ref: Any
    created_at: str = ""


@dataclass(frozen=True)
class EvidenceFinalizationRecord:
    """EvidenceFinalizationRecord（frozen）：证据最终化记录。

    status ∈ {"EVIDENCE_READY", "BLOCK"}。
    execution_id — 执行 ID（透传 outcome）。
    evidence_anchor — 证据锚点（= execution_id）。
    outcome_id — 执行结果 ID（透传 outcome）。
    created_at — 创建时间（透传 request）。
    """

    execution_id: str
    evidence_anchor: str
    status: str
    reason: str = ""
    created_at: str = ""
    outcome_id: Optional[str] = None


class EvidenceFinalizer:
    """EvidenceFinalizer：证据最终化边界（只建 EvidenceFinalizationRecord）。"""

    __slots__ = ()

    def finalize(self, source: Any) -> EvidenceFinalizationRecord:
        """装配 ExecutionOutcomeRecord → EvidenceFinalizationRecord（证据最终化边界契约）。

        接受 ExecutionOutcomeRecord 或 EvidenceFinalizationRequest（duck typing）。
        Fail-Closed（1/2/3）：
          - outcome 缺失 → BLOCK。
          - status != OUTCOME_READY → BLOCK。
          - execution_id 缺失 → BLOCK。
        """
        # 读取 outcome（接受 outcome 或 request）。
        outcome = getattr(source, "execution_outcome_ref", source)
        # 1. outcome 存在 → 否则 BLOCK。
        if outcome is None:
            return self._block(_MISSING_OUTCOME_REASON)
        # 2. status == OUTCOME_READY → 否则 BLOCK。
        if getattr(outcome, "status", "") != "OUTCOME_READY":
            return self._block(
                f"{_NOT_READY_REASON}: {getattr(outcome, 'status', '')}"
            )
        # 3. execution_id 存在 → 否则 BLOCK。
        execution_id = str(getattr(outcome, "execution_id", ""))
        if not execution_id:
            return self._block(_MISSING_EXECUTION_ID_REASON)
        # 仅 OUTCOME_READY 通过：透传 outcome/request 字段，不修改、不生成 Finding、
        # 不提交 bounty、不修改 evidence binding。
        return EvidenceFinalizationRecord(
            execution_id=execution_id,
            evidence_anchor=execution_id,
            status=EVIDENCE_READY,
            outcome_id=execution_id,
            created_at=str(getattr(source, "created_at", "")),
        )

    @staticmethod
    def _block(reason: str) -> EvidenceFinalizationRecord:
        """Fail-Closed：构造一个 BLOCK 证据最终化记录。"""
        return EvidenceFinalizationRecord(
            execution_id="",
            evidence_anchor="",
            status=EVIDENCE_BLOCKED,
            reason=reason,
            created_at="",
            outcome_id=None,
        )
