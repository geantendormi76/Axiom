# -*- coding: utf-8 -*-
"""
CanaryController — Phase 6 Canary Runtime 最编程排层骨架 (minimal vertical slice)。

职责边界（对齐 PHASE6-ORCHESTRATION-BOUNDARY-DESIGN.md / PHASE6-CANARY-MINIMAL-VERTICAL-SLICE-DESIGN.md）：

  负责:
    - state transition（维护 8 状态机，执行转移规则，保证不可回退）
    - gate invocation ordering 的骨架（预留顺序调用入口，不实现构建块）
    - audit append 的骨架（预留追加入口，不实现 I/O）
    - stop handling 的骨架（预留停止信号入口）

  禁止（结构性保证）:
    - load authorization（不读取 configs/local/authorized_canary.json）
    - 修改 finding / verdict（不接触 FindingRecord）
    - 调用网络 / 调用目标（无 socket / http / urllib，纯内存状态机）
    - 生成 bounty submission（不接触 BountySubmissionPackage）

对齐:
    - CANARY-EXECUTION-LIFECYCLE-CONTRACT.md（8 状态机 + 转移规则 + 不可回退）
    - PHASE6-CANARY-MINIMAL-VERTICAL-SLICE-DESIGN.md（安全不变量 INV-AUTH~INV-VERDICT）

本模块为纯状态机：仅依赖 stdlib（enum / typing），不导入任何网络 / 文件 / 构建块模块，
因此天然满足「无网络副作用」与「不创建授权文件」不变量。
"""
from __future__ import annotations

from enum import Enum
from typing import Set, Union


class CanaryState(str, Enum):
    """Canary 生命周期 8 状态（对齐 CANARY-EXECUTION-LIFECYCLE-CONTRACT §1）。"""

    REQUESTED = "REQUESTED"
    AUTHORIZED = "AUTHORIZED"
    VALIDATED = "VALIDATED"
    RUNNING = "RUNNING"
    STOPPED = "STOPPED"
    COMPLETED = "COMPLETED"
    FAILED = "FAILED"
    TERMINAL = "TERMINAL"


class IllegalTransitionError(Exception):
    """非法状态转移（含不可回退 / 终态不可变）。"""


# 允许的前向转移表（含终态结果固化至 TERMINAL）。
# 终态结果（COMPLETED / STOPPED / FAILED）只能固化至 TERMINAL；TERMINAL 无出边（不可变）。
# 对外暴露为只读视图：调用方不得 mutate（语义冻结，保证控制器转移判定与表一致）。
CANARY_TRANSITIONS: "dict[CanaryState, Set[CanaryState]]" = {
    CanaryState.REQUESTED: {CanaryState.AUTHORIZED},
    CanaryState.AUTHORIZED: {CanaryState.VALIDATED},
    CanaryState.VALIDATED: {CanaryState.RUNNING},
    CanaryState.RUNNING: {
        CanaryState.COMPLETED,
        CanaryState.STOPPED,
        CanaryState.FAILED,
    },
    CanaryState.COMPLETED: {CanaryState.TERMINAL},
    CanaryState.STOPPED: {CanaryState.TERMINAL},
    CanaryState.FAILED: {CanaryState.TERMINAL},
    CanaryState.TERMINAL: set(),
}

_CoercibleState = Union[CanaryState, str]


class CanaryController:
    """Phase 6 Canary 最编程排层骨架：纯状态机，不执行任何 I/O。"""

    __slots__ = ("_state",)

    def __init__(self) -> None:
        # 起始状态：REQUESTED（Pi request 后、AUTHORIZED 前）。
        self._state: CanaryState = CanaryState.REQUESTED

    # --------------------------------------------------------------
    # 状态访问
    # --------------------------------------------------------------
    @property
    def state(self) -> CanaryState:
        """当前状态（只读）。"""
        return self._state

    def can_transition_to(self, target: _CoercibleState) -> bool:
        """判断 target 是否为当前状态的允许下一状态。"""
        allowed = CANARY_TRANSITIONS[self._state]
        return self._coerce(target) in allowed

    def is_terminal(self) -> bool:
        """当前是否处于不可变终态 (TERMINAL)。"""
        return self._state == CanaryState.TERMINAL

    # --------------------------------------------------------------
    # 转移
    # --------------------------------------------------------------
    def transition_to(self, target: _CoercibleState) -> CanaryState:
        """
        转移到 target；非法转移（回退 / 跨步 / 终态再转移）抛 IllegalTransitionError。

        转移为纯内存操作：不读文件、不打开 socket、不修改任何构建块对象。
        """
        dst = self._coerce(target)
        allowed = CANARY_TRANSITIONS[self._state]
        if dst not in allowed:
            raise IllegalTransitionError(
                f"Illegal transition {self._state.value} -> {dst.value}; "
                f"allowed from {self._state.value}: "
                f"{sorted(v.value for v in allowed) or '(none)'}"
            )
        self._state = dst
        return self._state

    # --------------------------------------------------------------
    # 辅助
    # --------------------------------------------------------------
    @staticmethod
    def _coerce(value: _CoercibleState) -> CanaryState:
        if isinstance(value, CanaryState):
            return value
        try:
            return CanaryState(value)
        except ValueError as exc:
            raise IllegalTransitionError(f"Unknown canary state: {value!r}") from exc

    def __repr__(self) -> str:  # pragma: no cover - 调试辅助
        return f"CanaryController(state={self._state.value})"
