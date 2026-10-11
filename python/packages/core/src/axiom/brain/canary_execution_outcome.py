# -*- coding: utf-8 -*-
"""
ExecutionOutcomeBuilder + ExecutionOutcomeRecord（AT96-105）。

在 ControlledRuntimeExecutor 与 EvidenceFinalizer 之间建立执行结果边界。
建立 RuntimeExecutionRecord -> ExecutionOutcomeBuilder -> ExecutionOutcomeRecord。

职责：
  - ExecutionOutcomeRecord（frozen）：执行结果记录（execution_id / execution_status / target_scope /
    observations_ref / evidence_ref / created_at / status / reason）。
  - ExecutionOutcomeBuilder.build(runtime_execution_record)：将 RuntimeExecutionRecord 装配为
    ExecutionOutcomeRecord（执行结果边界契约）。

执行结果边界规则（Fail-Closed）：
  A. RuntimeExecutionRecord 缺失 → BLOCK。
  B. status != EXECUTION_READY → BLOCK。
  C. execution_id 缺失 → BLOCK。

关键约束（只建立执行结果边界，禁止进入真实执行）：
  - 仅装配 ExecutionOutcomeRecord（「执行结果是否就绪」的记录），不触发真实执行。
  - 不创建真实 execution（不 import run_targeted_audit；不调用 execute/run/launch）。
  - 不生成 Finding（不 import findings models）。
  - 不调用 EvidenceFinalizer（evidence_ref 仅占位，不消费既有 evidence 原语）。
  - 不修改 RuntimeExecutionRecord（只读 pulling；frozen 输入天然不可变）。
  - execution_id / execution_status / target_scope / created_at 仅透传 runtime_record 字段，不伪造。

禁止：
  - 读取 configs/local/authorized_canary.json（不 import os/json/Path；不打开任何文件）。
  - 调用 Runner（不 import run_targeted_audit；不调用 execute/run/launch）。
  - 触网（不 import requests/httpx/socket/urllib）。
  - 修改 evidence（不 import evidence binding/finalizer）。
  - 创建 Finding（不 import findings models）。
  - 自动提交 bounty。
  - 修改入参（runtime_execution_record；只读 pulling）。

依赖方向：本模块不 import canary_runtime_boundary / canary_controller / reporting / evidence
原语 / findings 原语 / execution adapter / execution runner adapter（避免循环依赖）。仅 duck typing
读取 runtime_execution_record 字段。
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Optional

# 执行结果状态。
OUTCOME_READY = "OUTCOME_READY"
OUTCOME_BLOCKED = "BLOCK"

# Fail-Closed 原因。
_MISSING_RECORD_REASON = "missing runtime execution record"
_NOT_READY_REASON = "runtime record not ready"
_MISSING_EXECUTION_ID_REASON = "missing execution_id"


@dataclass(frozen=True)
class ExecutionOutcomeRecord:
    """ExecutionOutcomeRecord（frozen）：执行结果记录。

    status ∈ {"OUTCOME_READY", "BLOCK"}。
    execution_id — 执行 ID（透传 runtime_record）。
    execution_status — 运行时状态（透传 runtime_record）。
    target_scope — 目标域（透传 result_ref.execution_contract_ref）。
    observations_ref — 观察引用（占位，透传 execution_id）。
    evidence_ref — 证据引用（占位；不调用 EvidenceFinalizer）。
    created_at — 创建时间（透传 runtime_record.started_at）。
    """

    execution_id: str
    execution_status: str
    target_scope: str
    observations_ref: Optional[str] = None
    evidence_ref: Optional[str] = None
    created_at: str = ""
    status: str = ""
    reason: str = ""


class ExecutionOutcomeBuilder:
    """ExecutionOutcomeBuilder：执行结果边界（只建 ExecutionOutcomeRecord）。"""

    __slots__ = ()

    def build(self, runtime_execution_record: Any) -> ExecutionOutcomeRecord:
        """装配 RuntimeExecutionRecord -> ExecutionOutcomeRecord（执行结果边界契约）。

        Fail-Closed（A/B/C）：
          - RuntimeExecutionRecord 缺失 → BLOCK。
          - status != EXECUTION_READY → BLOCK。
          - execution_id 缺失 → BLOCK。
        """
        # A. RuntimeExecutionRecord 缺失 → BLOCK。
        if runtime_execution_record is None:
            return self._block(_MISSING_RECORD_REASON)
        # B. status != EXECUTION_READY → BLOCK。
        if getattr(runtime_execution_record, "status", "") != "EXECUTION_READY":
            return self._block(
                f"{_NOT_READY_REASON}: {getattr(runtime_execution_record, 'status', '')}"
            )
        # C. execution_id 缺失 → BLOCK。
        execution_id = str(getattr(runtime_execution_record, "execution_id", ""))
        if not execution_id:
            return self._block(_MISSING_EXECUTION_ID_REASON)
        # 仅 EXECUTION_READY 通过：透传 runtime_record 字段，不修改、不生成 Finding、不调用
        # EvidenceFinalizer。
        return ExecutionOutcomeRecord(
            execution_id=execution_id,
            execution_status=str(getattr(runtime_execution_record, "status", "")),
            target_scope=self._target_scope(runtime_execution_record),
            observations_ref=execution_id,
            evidence_ref=None,
            created_at=str(getattr(runtime_execution_record, "started_at", "")),
            status=OUTCOME_READY,
        )

    # ------------------------------------------------------------------
    # 内部辅助（只读 pulling，不修改 source）
    # ------------------------------------------------------------------
    @staticmethod
    def _target_scope(runtime_execution_record: Any) -> str:
        """target_scope：透传 result_ref.execution_contract_ref（占位，不触达真实契约）。"""
        result_ref = getattr(runtime_execution_record, "result_ref", None)
        if result_ref is not None:
            return str(getattr(result_ref, "execution_contract_ref", ""))
        return ""

    @staticmethod
    def _block(reason: str) -> ExecutionOutcomeRecord:
        """Fail-Closed：构造一个 BLOCK 执行结果记录。"""
        return ExecutionOutcomeRecord(
            execution_id="",
            execution_status="",
            target_scope="",
            observations_ref=None,
            evidence_ref=None,
            created_at="",
            status=OUTCOME_BLOCKED,
            reason=reason,
        )
