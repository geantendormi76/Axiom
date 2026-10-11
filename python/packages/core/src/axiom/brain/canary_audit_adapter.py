# -*- coding: utf-8 -*-
"""
CanaryAuditAdapter — GateDecision -> Audit Record Adapter -> Structured Decision Event。

职责（对齐 PHASE6-CANARY-MINIMAL-VERTICAL-SLICE-DESIGN.md 的
"GateDecision -> Audit Record Adapter -> Structured Decision Event" 链）：

  负责:
    - 将单个 GateDecision 的结构化判定映射为审计事件 GateAuditEvent。
    - PASS (passed==True)  -> decision = "ALLOW"
    - FAIL (passed==False)  -> decision = "BLOCK"
    - Fail-Closed：输入 GateDecision 缺失（None / 非 GateDecision）
      -> decision = "BLOCK"，reason = "missing gate decision"。

  禁止（结构性保证）:
    - 创建 authorization（不读写 configs/local/authorized_canary.json；不 import pathlib/json）
    - 修改 verdict（不接触 FindingRecord；无 verdict 相关方法）
    - 调用网络（不 import socket/http/urllib/requests/urllib3/asyncio）
    - 执行 runner（不 import run_targeted_audit；无 run/execute 方法）

依赖注入式只读映射：adapter 通过 duck typing 读取 GateDecision 的 .gate/.passed/.reason，
不 import canary_controller，因此与 CanaryController 无循环依赖；可被 Controller 安全组合。

本模块为纯内存适配器：仅依赖 stdlib（dataclass / datetime / typing）。
"""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Optional


# 合法审计判定值。
ALLOW = "ALLOW"
BLOCK = "BLOCK"
ALLOWED_DECISIONS = frozenset({ALLOW, BLOCK})

# Fail-Closed：输入 GateDecision 缺失时的判定与原因。
MISSING_DECISION_REASON = "missing gate decision"


@dataclass(frozen=True)
class GateAuditEvent:
    """结构化 Gate 审计事件（最小字段：gate_name / decision / reason / timestamp）。"""

    gate_name: str
    decision: str  # "ALLOW" | "BLOCK"
    reason: str = ""
    timestamp: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())


class CanaryAuditAdapter:
    """GateDecision -> GateAuditEvent 适配器（纯内存，无 I/O）。"""

    __slots__ = ()

    def record(self, decision: Optional[Any]) -> GateAuditEvent:
        """
        将 GateDecision（或缺失）映射为结构化 GateAuditEvent。

        - 缺失（None / 无 .passed 属性）-> GateAuditEvent(BLOCK, reason="missing gate decision")。
        - passed == True  -> decision = "ALLOW"。
        - passed == False -> decision = "BLOCK"。

        纯只读映射：不读写文件、不打开 socket、不修改输入对象的 passed 字段、
        不接触 FindingRecord.verdict、不执行 runner。
        """
        if decision is None or not hasattr(decision, "passed"):
            return GateAuditEvent(gate_name="", decision=BLOCK, reason=MISSING_DECISION_REASON)

        passed = bool(getattr(decision, "passed", False))
        gate_name = str(getattr(decision, "gate", ""))
        raw_reason = getattr(decision, "reason", "")
        reason = (
            raw_reason
            if isinstance(raw_reason, str) and raw_reason
            else ("allowed" if passed else "gate rejected")
        )
        return GateAuditEvent(gate_name=gate_name, decision=ALLOW if passed else BLOCK, reason=reason)

    def __repr__(self) -> str:  # pragma: no cover - 调试辅助
        return "CanaryAuditAdapter()"
