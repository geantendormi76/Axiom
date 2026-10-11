# -*- coding: utf-8 -*-
"""
ExecutionLifecycleRecord + Lifecycle transition guard（AT46-50）。

对齐 Phase 6 AT46-50：ExecutionLifecycleRecord（frozen）+ Lifecycle transition guard。

职责：
  - ExecutionLifecycleRecord（frozen）：执行生命周期记录（lifecycle_id / target_scope / status /
    receipt_id(optional) / submission_id(optional) / reason）。
  - ExecutionLifecycleGuard：转移守卫（create / transition），强制执行**仅正向、不可回退**的
    转移语义。

转移表（仅正向，不可回退；终态无出边）：
    STARTED -> {EXECUTING, BLOCKED}
    EXECUTING -> {COMPLETED, BLOCKED}
    COMPLETED -> {SUBMITTED, BLOCKED}
    SUBMITTED -> {}  终态
    BLOCKED   -> {}  终态

禁止：
  - 回退转移（STARTED <- EXECUTING）→ IllegalLifecycleTransitionError。
  - 跨步转移（STARTED -> COMPLETED）→ IllegalLifecycleTransitionError。
  - 终态再转移 → IllegalLifecycleTransitionError。
  - 修改 record（frozen dataclass；用 dataclasses.replace 生成新副本）。
  - 触网 / 执行 runner / 调用外部平台（纯内存状态机）。

依赖方向：本模块不 import canary_runtime_boundary / canary_controller（避免循环依赖）。
"""
from __future__ import annotations

from dataclasses import dataclass, replace
from typing import Any, Optional

# 生命周期状态。
LIFECYCLE_STARTED = "LIFECYCLE_STARTED"
LIFECYCLE_EXECUTING = "LIFECYCLE_EXECUTING"
LIFECYCLE_COMPLETED = "LIFECYCLE_COMPLETED"
LIFECYCLE_SUBMITTED = "LIFECYCLE_SUBMITTED"
LIFECYCLE_BLOCKED = "LIFECYCLE_BLOCKED"

# 仅正向、不可回退的转移表（终态无出边）。
LIFECYCLE_TRANSITIONS: dict[str, frozenset[str]] = {
    LIFECYCLE_STARTED: frozenset({LIFECYCLE_EXECUTING, LIFECYCLE_BLOCKED}),
    LIFECYCLE_EXECUTING: frozenset({LIFECYCLE_COMPLETED, LIFECYCLE_BLOCKED}),
    LIFECYCLE_COMPLETED: frozenset({LIFECYCLE_SUBMITTED, LIFECYCLE_BLOCKED}),
    LIFECYCLE_SUBMITTED: frozenset(),
    LIFECYCLE_BLOCKED: frozenset(),
}


class IllegalLifecycleTransitionError(Exception):
    """非法生命周期转移（回退 / 跨步 / 终态再转移）。"""


@dataclass(frozen=True)
class ExecutionLifecycleRecord:
    """ExecutionLifecycleRecord（frozen）：执行生命周期记录。

    status ∈ {LIFECYCLE_STARTED, LIFECYCLE_EXECUTING, LIFECYCLE_COMPLETED,
              LIFECYCLE_SUBMITTED, LIFECYCLE_BLOCKED}。
    """

    lifecycle_id: str
    target_scope: str
    status: str = LIFECYCLE_STARTED
    receipt_id: Optional[str] = None
    submission_id: Optional[str] = None
    reason: str = ""


class ExecutionLifecycleGuard:
    """ExecutionLifecycleRecord 转移守卫（仅正向、不可回退）。"""

    __slots__ = ()

    def create(self, request: Any) -> ExecutionLifecycleRecord:
        """从 execution request 创建 STARTED 生命周期记录。"""
        return ExecutionLifecycleRecord(
            lifecycle_id=self._id(request),
            target_scope=str(getattr(request, "target_scope", "")),
            status=LIFECYCLE_STARTED,
        )

    def transition(self, record: ExecutionLifecycleRecord, target: str) -> ExecutionLifecycleRecord:
        """将 record 转移到 target；非法转移（回退 / 跨步 / 终态再转移）抛 IllegalLifecycleTransitionError。

        转移为纯内存操作：用 dataclasses.replace 生成新副本，不修改原 record。
        """
        allowed = LIFECYCLE_TRANSITIONS.get(record.status)
        if allowed is None:
            raise IllegalLifecycleTransitionError(
                f"Illegal transition {record.status} -> {target}; no known source state"
            )
        if target not in allowed:
            raise IllegalLifecycleTransitionError(
                f"Illegal transition {record.status} -> {target}; "
                f"allowed from {record.status}: {sorted(v for v in allowed) or '(none)'}"
            )
        return replace(record, status=target)

    @staticmethod
    def _id(request: Any) -> str:
        """lifecycle_id：由 target_scope + approved_methods 确定性派生（占位，未触网）。"""
        scope = str(getattr(request, "target_scope", ""))
        methods = ",".join(getattr(request, "approved_methods", ()) or ())
        return f"lifecycle:{scope}:{methods}"
