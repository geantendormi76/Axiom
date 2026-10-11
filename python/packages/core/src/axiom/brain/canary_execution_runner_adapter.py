# -*- coding: utf-8 -*-
"""
ExecutionRunnerAdapter + ExecutionResultRef（Phase 7, AT76-85）。

对齐 Phase 7 AT76-85：Execution Runner Adapter Boundary。只实现 Runner Adapter Contract；
不实现真实 Runner。建立 ControlledExecutionDecision -> ExecutionRunnerAdapter -> ExecutionResultRef。

职责：
  - ExecutionResultRef（frozen）：执行结果引用（result_id / execution_contract_ref /
    execution_policy_ref / status / reason）。
  - ExecutionRunnerAdapter.prepare(execution_decision)：将 ControlledExecutionDecision 装配为
    ExecutionResultRef（Runner Adapter 契约边界）。

Runner Adapter 契约规则（Fail-Closed）：
  A. 缺 execution decision (ControlledExecutionDecision) -> BLOCK。
  B. decision != ALLOW -> BLOCK。
  C.  otherwise -> CONTRACT_READY（透传 contract/policy 引用，不生成真实执行结果）。

关键约束（只实现 Runner Adapter Contract，禁止进入真实 Runner）：
  - 仅装配 ExecutionResultRef（「执行契约是否就绪」的引用），不触发真实执行。
  - 不创建真实 execution（不 import run_targeted_audit；不调用 prepare_execution / execute / run）。
  - 不生成真实执行结果（仅建引用，不消费 execution）。
  - result_id / execution_contract_ref / execution_policy_ref 仅透传 execution_decision 字段，不伪造。

禁止：
  - 读取 configs/local/authorized_canary.json（不 import os/json/Path；不打开任何文件）。
  - 调用 Runner（不 import run_targeted_audit；不调用 prepare_execution/execute/run）。
  - 触网（不 import requests/httpx/socket/urllib）。
  - 访问真实目标 / 执行动作 / 生成真实执行结果。
  - 修改 evidence（不 import evidence binding/finalizer）。
  - 自动提交 bounty。
  - 修改入参（execution_decision；只读 pulling）。

依赖方向：本模块不 import canary_runtime_boundary / canary_controller / reporting / evidence
原语 / canary_execution_adapter（避免循环依赖）。仅 duck typing 读取 execution_decision 字段。
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Optional

# 执行结果引用状态。
EXECUTION_RESULT_CONTRACT_READY = "CONTRACT_READY"
EXECUTION_RESULT_BLOCKED = "BLOCK"

# Fail-Closed 原因。
_MISSING_DECISION_REASON = "missing execution decision"
_NOT_ALLOWED_REASON = "execution decision not allowed"


@dataclass(frozen=True)
class ExecutionResultRef:
    """ExecutionResultRef（frozen）：执行结果引用。

    status ∈ {"CONTRACT_READY", "BLOCK"}。
    execution_contract_ref — 被执行的 target_scope（透传 execution_decision）。
    execution_policy_ref — 已评估的执行策略/授权引用（透传 execution_decision）。
    """

    result_id: str
    execution_contract_ref: str
    execution_policy_ref: str
    status: str
    reason: str = ""


class ExecutionRunnerAdapter:
    """ExecutionRunnerAdapter：Execution Runner Adapter 契约边界（只建 ExecutionResultRef）。"""

    __slots__ = ()

    def prepare(self, execution_decision: Any) -> ExecutionResultRef:
        """装配 ControlledExecutionDecision -> ExecutionResultRef（Runner Adapter 契约）。

        Fail-Closed（A/B）：
          - 缺 execution decision -> BLOCK。
          - decision != ALLOW -> BLOCK。
        """
        # A. 缺 execution decision -> BLOCK。
        if execution_decision is None:
            return self._block(_MISSING_DECISION_REASON)
        # B. decision != ALLOW -> BLOCK。
        if getattr(execution_decision, "status", "") != "ALLOW":
            return self._block(
                f"{_NOT_ALLOWED_REASON}: {getattr(execution_decision, 'status', '')}"
            )
        # 仅 ALLOW 通过：透传 execution_decision 字段，不生成真实执行结果。
        return ExecutionResultRef(
            result_id=self._result_id(execution_decision),
            execution_contract_ref=str(getattr(execution_decision, "target_scope", "")),
            execution_policy_ref=str(getattr(execution_decision, "authorization_ref", "")),
            status=EXECUTION_RESULT_CONTRACT_READY,
        )

    # ------------------------------------------------------------------
    # 内部辅助（Fail-Closed）
    # ------------------------------------------------------------------
    @staticmethod
    def _result_id(execution_decision: Any) -> str:
        """result_id：由 target_scope + authorization_ref 确定性派生（占位，不触网）。"""
        payload = f"{getattr(execution_decision, 'target_scope', '')}|{getattr(execution_decision, 'authorization_ref', '')}".encode("utf-8")
        return f"result:{len(payload):x}"

    @staticmethod
    def _block(reason: str) -> ExecutionResultRef:
        """Fail-Closed：构造一个 BLOCK 执行结果引用。"""
        return ExecutionResultRef(
            result_id="",
            execution_contract_ref="",
            execution_policy_ref="",
            status=EXECUTION_RESULT_BLOCKED,
            reason=reason,
        )
