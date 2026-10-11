# -*- coding: utf-8 -*-
"""
Minimal Controlled Canary Runtime Skeleton（Phase 7, AT86-95）。

对齐 Phase 7 AT86-95：只建立真实运行骨架，不连接真实目标。建立
RuntimeExecutionRequest -> RuntimeExecutionRecord -> ExecutionReceipt（骨架）。

职责：
  - RuntimeExecutionRequest（frozen）：运行时执行请求（execution_contract_ref / execution_policy_ref
    / authorization_ref / target_scope / approved_methods）。
  - RuntimeExecutionRecord（frozen）：运行时执行记录（execution_id / status / started_at /
    finished_at / result_ref / receipt_ref）。
  - ControlledRuntimeExecutor：仅允许 prepare()（request -> policy check -> create
    RuntimeExecutionRecord -> return reference）。

状态机（仅正向、不可回退；终态无出边）：
    CREATED -> {AUTHORIZED, FAILED}
    AUTHORIZED -> {EXECUTION_READY, FAILED}
    EXECUTION_READY -> {COMPLETED, FAILED}
    COMPLETED -> {}  终态
    FAILED   -> {}  终态
    BLOCK     -> {}  Fail-Closed 终态（非法转移抛 IllegalLifecycleTransitionError）

行为（Fail-Closed）：
  B. 缺 authorization -> BLOCK。
  C. 缺 execution contract -> BLOCK。
  D. 状态机非法跳转（回退 / 跨步 / 终态再转移）抛 IllegalLifecycleTransitionError。

关键约束（只建立运行骨架，禁止进入真实执行）：
  - 仅装配 RuntimeExecutionRecord（「运行时执行是否就绪」的记录），不触发真实执行。
  - 不创建真实 execution（不 import run_targeted_audit；不调用 prepare_execution / execute / run / launch）。
  - 不访问真实目标 / 不触网 / 不扫描。
  - execution_id / started_at 仅占位派生，不伪造真实时间戳来源。

禁止：
  - 读取 configs/local/authorized_canary.json（不 import os/json/Path；不打开任何文件）。
  - 调用 Runner（不 import run_targeted_audit；不调用 execute/run/launch）。
  - 触网（不 import requests/httpx/socket/urllib）。
  - 修改 evidence（不 import evidence binding/finalizer）。
  - 自动提交 bounty。
  - 修改入参（request；只读 pulling）。

依赖方向：本模块不 import canary_runtime_boundary / canary_controller / reporting / evidence
原语 / execution adapter / execution runner adapter（避免循环依赖）。仅 duck typing 读取 request 字段。
"""
from __future__ import annotations

from dataclasses import dataclass, replace
from typing import Any, Optional

# 运行时执行状态。
CREATED = "CREATED"
AUTHORIZED = "AUTHORIZED"
EXECUTION_READY = "EXECUTION_READY"
COMPLETED = "COMPLETED"
FAILED = "FAILED"
BLOCK = "BLOCK"  # Fail-Closed 终态（非法状态，非状态机前向状态）

# 仅正向、不可回退的转移表（终态无出边）。
_RUNTIME_TRANSITIONS: dict[str, frozenset[str]] = {
    CREATED: frozenset({AUTHORIZED, FAILED}),
    AUTHORIZED: frozenset({EXECUTION_READY, FAILED}),
    EXECUTION_READY: frozenset({COMPLETED, FAILED}),
    COMPLETED: frozenset(),
    FAILED: frozenset(),
    BLOCK: frozenset(),
}


class IllegalLifecycleTransitionError(Exception):
    """非法运行时状态转移（回退 / 跨步 / 终态再转移）。"""


@dataclass(frozen=True)
class RuntimeExecutionRequest:
    """RuntimeExecutionRequest（frozen）：运行时执行请求。

    execution_contract_ref — 执行契约引用（ExecutionContractRef 语义）。
    execution_policy_ref — 执行策略引用（ExecutionPolicy 语义）。
    authorization_ref — 授权引用（透传）。
    target_scope — 目标域（精确匹配）。
    approved_methods — 批准的方法集合（如 ("GET", "HEAD")）。
    """

    execution_contract_ref: Any
    execution_policy_ref: Any
    authorization_ref: Any
    target_scope: str
    approved_methods: tuple


@dataclass(frozen=True)
class RuntimeExecutionRecord:
    """RuntimeExecutionRecord（frozen）：运行时执行记录。

    status ∈ {CREATED, AUTHORIZED, EXECUTION_READY, COMPLETED, FAILED, BLOCK}。
    """

    execution_id: str
    status: str
    started_at: str = ""
    finished_at: str = ""
    result_ref: Optional[Any] = None
    receipt_ref: Optional[Any] = None

    def transition(self, target: str) -> "RuntimeExecutionRecord":
        """将 record 转移到 target；非法转移（回退 / 跨步 / 终态再转移）抛 IllegalLifecycleTransitionError。

        转移为纯内存操作：用 dataclasses.replace 生成新副本，不修改原 record。
        """
        allowed = _RUNTIME_TRANSITIONS.get(self.status)
        if allowed is None or target not in allowed:
            raise IllegalLifecycleTransitionError(
                f"Illegal transition {self.status} -> {target}; "
                f"allowed from {self.status}: {sorted(v for v in allowed) if allowed else '(none)'}"
            )
        return replace(self, status=target)


class ControlledRuntimeExecutor:
    """ControlledRuntimeExecutor：运行时执行骨架（仅 prepare()；不实现真实 Runner）。"""

    __slots__ = ()

    def prepare(self, request: Any) -> RuntimeExecutionRecord:
        """request -> policy check -> create RuntimeExecutionRecord -> return reference。

        Fail-Closed（B/C）：
          - 缺 authorization -> BLOCK。
          - 缺 execution contract -> BLOCK。
        状态机（D）：CREATED -> AUTHORIZED -> EXECUTION_READY。
        """
        # B. 缺 authorization -> BLOCK。
        if request is None or getattr(request, "authorization_ref", None) is None:
            return self._record(BLOCK, "missing authorization")
        # C. 缺 execution contract -> BLOCK。
        if getattr(request, "execution_contract_ref", None) is None:
            return self._record(BLOCK, "missing execution contract")
        # D. 状态机：CREATED -> AUTHORIZED -> EXECUTION_READY。
        record = RuntimeExecutionRecord(
            execution_id=self._execution_id(request),
            status=CREATED,
            started_at=self._now(),
        )
        record = record.transition(AUTHORIZED)
        record = record.transition(EXECUTION_READY)
        return record

    # ------------------------------------------------------------------
    # 内部辅助（只读 pulling，不修改 source）
    # ------------------------------------------------------------------
    def _record(self, status: str, reason: str) -> RuntimeExecutionRecord:
        """Fail-Closed：构造一个 BLOCK 运行时执行记录。"""
        return RuntimeExecutionRecord(
            execution_id="",
            status=status,
            started_at="",
            finished_at="",
            result_ref=None,
            receipt_ref=None,
        )

    @staticmethod
    def _execution_id(request: Any) -> str:
        """execution_id：由 target_scope 确定性派生（占位，不触网）。"""
        scope = str(getattr(request, "target_scope", ""))
        return f"runtime:{len(scope):x}"

    @staticmethod
    def _now() -> str:
        """started_at 占位值（不依赖真实时钟源，保持确定性）。"""
        return ""
