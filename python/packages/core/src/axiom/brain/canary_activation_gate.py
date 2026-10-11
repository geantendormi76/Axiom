# -*- coding: utf-8 -*-
"""
CanaryActivationGate + ActivationDecision（AT56-65）。

对齐 Phase 6 AT56-65：Live Canary Activation Readiness Gate。只建立 activation decision
boundary；禁止进入真实 Canary 执行。

职责：
  - ActivationDecision（frozen）：激活裁决（status / reason / authorization_ref / submission_ref /
    evidence_binding_id）。
  - CanaryActivationGate.activate(submission_authorization, evidence_binding, execution_contract)：
    将「授权裁决 + 证据绑定 + 执行契约」装配为 ActivationDecision（激活就绪裁决）。

激活就绪规则（Fail-Closed）：
  A. 缺 submission authorization -> BLOCK。
  B. authorization != ALLOW -> BLOCK。
  C. 缺 evidence binding -> BLOCK。
  D. 缺 execution contract -> BLOCK。

关键约束（只建立 activation decision boundary，禁止进入真实执行）：
  - 仅装配 ActivationDecision（「是否具备激活就绪条件」的裁决），不触发真实 Canary 执行。
  - 不创建真实 execution（不 import run_targeted_audit；不调用 prepare_execution / execute）。
  - authorization_ref / evidence_binding_id 仅透传入参字段，不伪造。

禁止：
  - 读取 configs/local/authorized_canary.json（不 import os/json/Path；不打开任何文件）。
  - 调用 Runner（不 import run_targeted_audit；不调用 prepare_execution）。
  - 触网（不 import requests/httpx/socket/urllib）。
  - 提交 bounty（不引用外部提交平台）。
  - 修改入参（submission_authorization / evidence_binding / execution_contract；只读 pulling）。

依赖方向：本模块不 import canary_runtime_boundary / canary_controller / reporting（避免循环依赖）。
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Optional

# 激活裁决状态。
ACTIVATION_ALLOWED = "ALLOW"
ACTIVATION_BLOCKED = "BLOCK"

# Fail-Closed 原因。
_MISSING_AUTHORIZATION_REASON = "missing submission authorization"
_NOT_ALLOWED_REASON = "authorization not allowed"
_MISSING_EVIDENCE_REASON = "missing evidence binding"
_MISSING_CONTRACT_REASON = "missing execution contract"


@dataclass(frozen=True)
class ActivationDecision:
    """ActivationDecision（frozen）：Live Canary 激活就绪裁决。

    status ∈ {"ALLOW", "BLOCK"}。
    authorization_ref / submission_ref / evidence_binding_id — 透传入参引用。
    """

    status: str
    reason: str = ""
    authorization_ref: Optional[str] = None
    submission_ref: Optional[str] = None
    evidence_binding_id: Optional[str] = None


class CanaryActivationGate:
    """CanaryActivationGate：Live Canary 激活就绪裁决（只建立 activation decision boundary）。"""

    __slots__ = ()

    def activate(
        self,
        submission_authorization: Any,
        evidence_binding: Any,
        execution_contract: Any,
    ) -> ActivationDecision:
        """装配 submission_authorization + evidence_binding + execution_contract -> ActivationDecision。

        Fail-Closed（A/B/C/D）：
          - 缺 submission authorization -> BLOCK。
          - authorization != ALLOW -> BLOCK。
          - 缺 evidence binding -> BLOCK。
          - 缺 execution contract -> BLOCK。
        """
        if submission_authorization is None:
            return self._block(_MISSING_AUTHORIZATION_REASON)
        # B: authorization != ALLOW -> BLOCK。
        if getattr(submission_authorization, "status", "") != ACTIVATION_ALLOWED:
            return self._block(f"{_NOT_ALLOWED_REASON}: {getattr(submission_authorization, 'status', '')}")
        # C: 缺 evidence binding -> BLOCK。
        if evidence_binding is None:
            return self._block(_MISSING_EVIDENCE_REASON)
        # D: 缺 execution contract -> BLOCK。
        if execution_contract is None:
            return self._block(_MISSING_CONTRACT_REASON)
        # 仅全部齐备通过：透传入参引用，不伪造。
        return ActivationDecision(
            status=ACTIVATION_ALLOWED,
            reason="canary activation readiness gate passed",
            authorization_ref=str(getattr(submission_authorization, "authorized_by", "")),
            submission_ref=str(getattr(evidence_binding, "created_from_final_package", "")),
            evidence_binding_id=str(getattr(evidence_binding, "evidence_anchor", "")),
        )

    # ------------------------------------------------------------------
    # 内部辅助（Fail-Closed）
    # ------------------------------------------------------------------
    @staticmethod
    def _block(reason: str) -> ActivationDecision:
        """Fail-Closed：构造一个 BLOCK 激活裁决。"""
        return ActivationDecision(
            status=ACTIVATION_BLOCKED,
            reason=reason,
            authorization_ref=None,
            submission_ref=None,
            evidence_binding_id=None,
        )
