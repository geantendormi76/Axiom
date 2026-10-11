# -*- coding: utf-8 -*-
"""
ControlledExecutionGate + ExecutionPolicy + ControlledExecutionRequest + ControlledExecutionDecision
（Phase 7, AT66-75）。

对齐 Phase 7 AT66-75：Controlled Execution Capability Boundary。只建立 Runner 接口契约；
禁止实现真实 Runner / 禁止网络 / 禁止真实目标。

职责：
  - ExecutionPolicy（frozen）：执行策略（allowed_methods / target_scope / max_actions /
    authorization_ref / activation_ref）。
  - ControlledExecutionRequest（frozen）：执行请求（execution_contract_ref / activation_decision /
    policy）。
  - ControlledExecutionDecision（frozen）：执行策略裁决（status / reason / authorization_ref /
    activation_ref / target_scope）。
  - ControlledExecutionGate.evaluate(request)：装配 execution contract + activation decision +
    policy -> ControlledExecutionDecision（执行策略就绪裁决）。

执行策略裁决规则（Fail-Closed）：
  A. 缺 activation decision -> BLOCK。
  B. activation != ALLOW -> BLOCK。
  C. 缺 execution contract -> BLOCK。
  D. policy 不匹配（scope 不匹配 / method 未覆盖）-> BLOCK。

关键约束（只建立 Runner 接口契约，禁止进入真实执行）：
  - 仅装配 ControlledExecutionDecision（「是否满足执行策略」的裁决），不触发真实执行。
  - 不创建真实 execution（不 import run_targeted_audit；不调用 prepare_execution / execute / run）。
  - 不生成执行结果（仅裁决，不生成 result）。
  - 不修改 evidence（不 import evidence binding/finalizer）。
  - authorization_ref / activation_ref / target_scope 仅透传 policy 字段，不伪造。

禁止：
  - 读取 configs/local/authorized_canary.json（不 import os/json/Path；不打开任何文件）。
  - 调用 Runner（不 import run_targeted_audit；不调用 prepare_execution/execute/run）。
  - 触网（不 import requests/httpx/socket/urllib）。
  - 访问真实目标 / 执行动作 / 生成执行结果。
  - 修改 evidence / 自动提交 bounty。
  - 修改入参（execution_contract_ref / activation_decision / policy；只读 pulling）。

依赖方向：本模块不 import canary_runtime_boundary / canary_controller / reporting / evidence
原语（避免循环依赖）。
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Optional

# 执行策略裁决状态。
CONTROLLED_EXECUTION_ALLOWED = "ALLOW"
CONTROLLED_EXECUTION_BLOCKED = "BLOCK"

# Fail-Closed 原因。
_MISSING_ACTIVATION_REASON = "missing activation decision"
_NOT_ALLOWED_REASON = "activation not allowed"
_MISSING_CONTRACT_REASON = "missing execution contract"
_SCOPE_MISMATCH_REASON = "policy scope mismatch"
_METHOD_MISMATCH_REASON = "policy methods do not cover contract methods"


@dataclass(frozen=True)
class ExecutionPolicy:
    """ExecutionPolicy（frozen）：执行策略。

    allowed_methods — 允许的方法集合（如 ("GET", "HEAD")）。
    target_scope — 允许的目标域（精确匹配）。
    max_actions — 最大动作数上限（裁决不消费，仅透传）。
    authorization_ref — 授权引用（透传）。
    activation_ref — 激活引用（透传）。
    """

    allowed_methods: tuple
    target_scope: str
    max_actions: int
    authorization_ref: str
    activation_ref: str


@dataclass(frozen=True)
class ControlledExecutionRequest:
    """ControlledExecutionRequest（frozen）：执行请求。

    execution_contract_ref — 执行契约引用（ExecutionContractRef 语义）。
    activation_decision — 激活裁决（ActivationDecision 语义）。
    policy — 执行策略（ExecutionPolicy）。
    """

    execution_contract_ref: Any
    activation_decision: Any
    policy: Any


@dataclass(frozen=True)
class ControlledExecutionDecision:
    """ControlledExecutionDecision（frozen）：执行策略裁决。

    status ∈ {"ALLOW", "BLOCK"}。
    authorization_ref / activation_ref / target_scope — 透传 policy 字段。
    """

    status: str
    reason: str = ""
    authorization_ref: Optional[str] = None
    activation_ref: Optional[str] = None
    target_scope: Optional[str] = None


class ControlledExecutionGate:
    """ControlledExecutionGate：执行策略裁决（只建立 Runner 接口契约）。"""

    __slots__ = ()

    def evaluate(self, request: Any) -> ControlledExecutionDecision:
        """装配 execution contract + activation decision + policy -> ControlledExecutionDecision。

        Fail-Closed（A/B/C/D）：
          - 缺 activation decision -> BLOCK。
          - activation != ALLOW -> BLOCK。
          - 缺 execution contract -> BLOCK。
          - policy 不匹配（scope 不匹配 / method 未覆盖）-> BLOCK。
        """
        # A. 缺 activation decision -> BLOCK。
        if request.activation_decision is None:
            return self._block(_MISSING_ACTIVATION_REASON)
        # B. activation != ALLOW -> BLOCK。
        if getattr(request.activation_decision, "status", "") != "ALLOW":
            return self._block(f"{_NOT_ALLOWED_REASON}: {getattr(request.activation_decision, 'status', '')}")
        # C. 缺 execution contract -> BLOCK。
        if request.execution_contract_ref is None:
            return self._block(_MISSING_CONTRACT_REASON)
        # D. policy 不匹配 -> BLOCK。
        policy = request.policy
        contract = request.execution_contract_ref
        # scope 必须精确匹配。
        if str(getattr(policy, "target_scope", "")) != str(getattr(contract, "target_scope", "")):
            return self._block(
                f"{_SCOPE_MISMATCH_REASON}: {getattr(policy, 'target_scope', '')} != "
                f"{getattr(contract, 'target_scope', '')}"
            )
        # method 必须覆盖（contract 的 approved_methods 必须是 policy allowed_methods 的子集）。
        allowed = set(getattr(policy, "allowed_methods", ()) or ())
        approved = set(getattr(contract, "approved_methods", ()) or ())
        if not approved.issubset(allowed):
            return self._block(
                f"{_METHOD_MISMATCH_REASON}: approved={sorted(approved)} not subset of "
                f"allowed={sorted(allowed)}"
            )
        # 全部通过：透传 policy 字段，不伪造。
        return ControlledExecutionDecision(
            status=CONTROLLED_EXECUTION_ALLOWED,
            reason="controlled execution policy evaluated",
            authorization_ref=str(getattr(policy, "authorization_ref", "")),
            activation_ref=str(getattr(policy, "activation_ref", "")),
            target_scope=str(getattr(policy, "target_scope", "")),
        )

    # ------------------------------------------------------------------
    # 内部辅助（Fail-Closed）
    # ------------------------------------------------------------------
    @staticmethod
    def _block(reason: str) -> ControlledExecutionDecision:
        """Fail-Closed：构造一个 BLOCK 执行策略裁决。"""
        return ControlledExecutionDecision(
            status=CONTROLLED_EXECUTION_BLOCKED,
            reason=reason,
            authorization_ref=None,
            activation_ref=None,
            target_scope=None,
        )
