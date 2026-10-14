# -*- coding: utf-8 -*-
"""
CanaryAuditAdapter — GateDecision -> Audit Record Adapter -> Structured Decision Event。

职责（对齐 PHASE6-CANARY-MINIMAL-VERTICAL-SLICE-DESIGN.md 的
"GateDecision -> Audit Record Adapter -> Structured Decision Event" 链）：

  负责:
    - 将单个 GateDecision 的结构化判定映射为审计事件 GateAuditEvent（局部决策）。
    - PASS (passed==True)  -> decision = "ALLOW"（仅表示本门禁通过）。
    - FAIL (passed==False) -> decision = "BLOCK"。
    - Fail-Closed：输入 GateDecision 缺失（None / 非 GateDecision）
      -> decision = "BLOCK"，reason = "missing gate decision"。
    - 由完整四因子真实布尔值生成整体审计决策（record_overall_decision）。

四因子真实状态语义（本模块核心不变量）：
    - gate_factors 采用固定顺序四元素结构，元素类型为 bool | None。
    - 单个门禁事件只能将自身已知因子设置为真实布尔值，其余未确认因子为 None。
    - promotion 不属于四个基础因子，不得用 promotion 的结果填充四因子（全 None）。
    - 缺失 / 未知 / 未执行的因子不得默认为 True，也不得伪造四因子全部通过。
    - invariant_checksum 对确定性规范化序列化计算，准确覆盖 None 与布尔值。

  禁止（结构性保证）:
    - 创建 authorization（不读写 configs/local/authorized_canary.json；不 import pathlib/json）
    - 修改 verdict（不接触 FindingRecord；无 verdict 相关方法）
    - 调用网络（不 import socket/http/urllib/requests/urllib3/asyncio）
    - 执行 runner（不 import run_targeted_audit；无 run/execute 方法）

依赖注入式只读映射：adapter 通过 duck typing 读取 GateDecision 的 .gate/.passed/.reason，
不 import canary_controller，因此与 CanaryController 无循环依赖；可被 Controller 安全组合。

本模块为纯内存适配器：仅依赖 stdlib（dataclass / datetime / typing / hashlib）。
"""
from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Mapping, Optional, Sequence, Tuple


# 合法审计判定值。
ALLOW = "ALLOW"
BLOCK = "BLOCK"
ALLOWED_DECISIONS = frozenset({ALLOW, BLOCK})

# Fail-Closed：输入 GateDecision 缺失时的判定与原因。
MISSING_DECISION_REASON = "missing gate decision"

# 整体审计决策的 gate_name 标签（区别于单个门禁的局部决策）。
OVERALL_DECISION_GATE = "overall"

# 审计契约四因子（固定顺序，对齐 CANARY-AUDIT-RECORD-CONTRACT gate_factors）。
# 与 Gate Chain 前四 gate 一一对应：
#   authorization -> artifact_valid / scope -> scope_valid / roe -> roe_valid / verification -> verifier_ready
GATE_FACTORS_ORDER: Tuple[str, ...] = (
    "artifact_valid",
    "scope_valid",
    "roe_valid",
    "verifier_ready",
)

# gate_name -> factor_key 映射（仅前四 gate 属于四因子；promotion 为独立晋级边）。
GATE_NAME_TO_FACTOR: Mapping[str, str] = {
    "authorization": "artifact_valid",
    "scope": "scope_valid",
    "roe": "roe_valid",
    "verification": "verifier_ready",
}


class GateContractError(ValueError):
    """审计契约四因子不合法（缺失 / 非布尔 / 数量不符）—— Fail-Closed。"""


def _serialize_factor(value: Any) -> str:
    """因子值的确定性字符串表示：None -> "None"，bool -> "True"/"False"。"""
    if value is None:
        return "None"
    return str(bool(value))


def _normalize_factor(name: str, value: Any, *, allow_none: bool) -> Any:
    """将单个因子规范化为 bool | None。

    - None：allow_none=True 时保留 None；否则 Fail-Closed。
    - 非 bool（int / str / ...）：一律 Fail-Closed（拒绝伪布尔）。
    - bool：原样返回。
    """
    if value is None:
        if allow_none:
            return None
        raise GateContractError(f"gate factor '{name}' must be bool (got None)")
    if not isinstance(value, bool):
        raise GateContractError(
            f"gate factor '{name}' must be bool, got {type(value).__name__}"
        )
    return value


def canonical_gate_factors(
    factors: Optional[Mapping[str, Any] | Sequence[Any]],
    *,
    allow_none: bool = False,
) -> Tuple[Any, ...]:
    """将四因子规范化为固定顺序四元素元组 (artifact_valid, scope_valid, roe_valid, verifier_ready)。

    接受两种输入：
      - Mapping：{"artifact_valid": bool | None, ...}（契约字典形式）。
      - Sequence：长度为 4 的序列（按 GATE_FACTORS_ORDER 顺序）。

    - allow_none=False（默认，严格）：缺失键 / None / 非布尔 / 数量不符 -> GateContractError。
      用于整体审计决策：缺失或未知因子不得生成整体 ALLOW。
    - allow_none=True：允许 None（保留为 None），仅拒绝非布尔与数量不符。
      用于规范化序列化（checksum 需准确覆盖 None）。

    纯计算，无 I/O。
    """
    if isinstance(factors, Mapping):
        missing = [name for name in GATE_FACTORS_ORDER if name not in factors]
        if missing:
            raise GateContractError(f"missing gate factor(s): {missing}")
        values = [
            _normalize_factor(name, factors[name], allow_none=allow_none)
            for name in GATE_FACTORS_ORDER
        ]
        return tuple(values)
    if isinstance(factors, (tuple, list)):
        if len(factors) != len(GATE_FACTORS_ORDER):
            raise GateContractError(
                f"gate factors must have {len(GATE_FACTORS_ORDER)} entries, "
                f"got {len(factors)}"
            )
        values = [
            _normalize_factor(GATE_FACTORS_ORDER[index], value, allow_none=allow_none)
            for index, value in enumerate(factors)
        ]
        return tuple(values)
    raise GateContractError(
        f"gate factors must be mapping or sequence, got {type(factors).__name__}"
    )


def compute_invariant_checksum(
    factors: Optional[Mapping[str, Any] | Sequence[Any]],
) -> str:
    """invariant_checksum = SHA-256 over deterministic serialization of gate_factors。

    规范化序列化（固定顺序、固定格式，准确覆盖 None 与布尔值）：
      artifact_valid:<v>;scope_valid:<v>;roe_valid:<v>;verifier_ready:<v>
    其中 <v> 为 None 的 "None" 或布尔的 "True"/"False"。

    纯计算、跨运行可复现；修改任一因子（含 None<->bool）-> 校验值改变（防篡改）。
    """
    canonical = canonical_gate_factors(factors, allow_none=True)
    payload = ";".join(
        f"{name}:{_serialize_factor(value)}"
        for name, value in zip(GATE_FACTORS_ORDER, canonical)
    ).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


def evaluate_gate_decision(
    factors: Optional[Mapping[str, Any] | Sequence[Any]],
) -> Tuple[str, str]:
    """四因子（完整真实布尔）-> (decision, invariant_checksum)。

    - 四布尔全真 -> ALLOW；任一为假 -> BLOCK。
    - 缺失因子 / None / 非法类型 -> GateContractError（Fail-Closed，不产生 ALLOW）。
    """
    canonical = canonical_gate_factors(factors, allow_none=False)
    decision = ALLOW if all(canonical) else BLOCK
    checksum = compute_invariant_checksum(canonical)
    return decision, checksum


def verify_invariant_checksum(
    factors: Optional[Mapping[str, Any] | Sequence[Any]],
    checksum: Optional[str],
) -> bool:
    """校验 checksum 是否与当前 gate_factors 的规范化序列化一致。

    因子不合法或缺失 checksum 时返回 False（Fail-Closed）。
    """
    try:
        return compute_invariant_checksum(factors) == str(checksum)
    except GateContractError:
        return False


def _per_gate_factors(gate_name: str, passed: bool) -> Tuple[Any, ...]:
    """由单个 gate 的判定构造四因子元组（局部决策语义）。

    - 属于四因子的 gate（authorization/scope/roe/verification）：自身因子 = passed（真实布尔），
      其余三因子 = None（未确认，不得默认为 True）。
    - 不属于四因子的 gate（如 promotion）：四因子全部 = None
      （promotion 为独立晋级边，不得把 passed 复制到四个全局因子）。

    单个门禁事件的 ALLOW 只表示本门禁通过，不得宣称整体审计已经放行。
    """
    canonical: list[Any] = [None] * len(GATE_FACTORS_ORDER)
    factor_name = GATE_NAME_TO_FACTOR.get(gate_name)
    if factor_name is not None:
        canonical[GATE_FACTORS_ORDER.index(factor_name)] = bool(passed)
    return tuple(canonical)


@dataclass(frozen=True)
class GateAuditEvent:
    """结构化 Gate 审计事件（审计契约字段：gate_name / decision / reason / timestamp
    + gate_factors / invariant_checksum）。

    - gate_factors：四因子元组 (artifact_valid, scope_valid, roe_valid, verifier_ready)，
      元素类型为 bool | None。局部决策：自身因子为真实布尔、其余为 None；
      整体决策：四个因子均为真实布尔。
    - invariant_checksum：SHA-256 over deterministic serialization of gate_factors
      （准确覆盖 None 与布尔值）。

    新字段带默认值，保证既有直接构造 GateAuditEvent 的调用向后兼容。
    """

    gate_name: str
    decision: str  # "ALLOW" | "BLOCK"
    reason: str = ""
    timestamp: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    gate_factors: Tuple[Any, ...] = ()
    invariant_checksum: str = ""


class CanaryAuditAdapter:
    """GateDecision -> GateAuditEvent 适配器（纯内存，无 I/O）。"""

    __slots__ = ()

    def record(
        self,
        decision: Optional[Any],
        *,
        gate_factors: Optional[Mapping[str, Any] | Sequence[Any]] = None,
    ) -> GateAuditEvent:
        """将 GateDecision（或缺失）映射为结构化 GateAuditEvent（局部决策）。

        - 缺失（None / 无 .passed 属性）-> GateAuditEvent(BLOCK, reason="missing gate decision")，
          四因子全 None。
        - passed == True  -> decision = "ALLOW"（本门禁通过）。
        - passed == False -> decision = "BLOCK"（本门禁失败）。

        审计契约四因子：
          - gate_factors 显式提供时：经 canonical_gate_factors(allow_none=False) 规范化并校验，
            必须为完整四因子真实布尔（缺失 / None / 非布尔 -> GateContractError），
            decision 由四因子计算（四布尔全真 ⇔ ALLOW，任一为假 ⇔ BLOCK）。
          - gate_factors 未提供时：由该 gate 自身判定构造四因子（见 _per_gate_factors），
            自身因子为真实布尔、其余为 None；decision 为本门禁局部判定（passed ⇔ ALLOW）。

        纯只读映射：不读写文件、不打开 socket、不修改输入对象的 passed 字段、
        不接触 FindingRecord.verdict、不执行 runner。
        """
        if decision is None or not hasattr(decision, "passed"):
            return GateAuditEvent(
                gate_name="",
                decision=BLOCK,
                reason=MISSING_DECISION_REASON,
                gate_factors=(None, None, None, None),
                invariant_checksum=compute_invariant_checksum((None, None, None, None)),
            )

        passed = bool(getattr(decision, "passed", False))
        gate_name = str(getattr(decision, "gate", ""))
        raw_reason = getattr(decision, "reason", "")
        reason = (
            raw_reason
            if isinstance(raw_reason, str) and raw_reason
            else ("allowed" if passed else "gate rejected")
        )
        if gate_factors is not None:
            # 显式提供完整四因子 -> 按四因子规则生成判定（Fail-Closed 校验）。
            canonical = canonical_gate_factors(gate_factors, allow_none=False)
            decision_value = ALLOW if all(canonical) else BLOCK
        else:
            # 局部决策：自身因子真实、其余 None；decision 为本门禁判定。
            canonical = _per_gate_factors(gate_name, passed)
            decision_value = ALLOW if passed else BLOCK
        return GateAuditEvent(
            gate_name=gate_name,
            decision=decision_value,
            reason=reason,
            gate_factors=canonical,
            invariant_checksum=compute_invariant_checksum(canonical),
        )

    def record_overall_decision(
        self,
        factors: Mapping[str, Any] | Sequence[Any],
        *,
        reason: Optional[str] = None,
    ) -> GateAuditEvent:
        """由完整四因子真实布尔值生成整体审计决策。

        - 必须为完整四因子真实布尔（缺失 / None / 非布尔 -> GateContractError，Fail-Closed）。
        - 四布尔全真 -> ALLOW；任一为假 -> BLOCK。
        - gate_factors 为四个真实布尔（区别于局部决策的 None 占位）。
        - 缺失或未知因子不得生成整体 ALLOW。

        与局部决策（record）的区别：record 只证明单个门禁的结果（其余因子 None）；
        本方法证明四个全局门禁的整体状态（四因子齐全）。
        """
        canonical = canonical_gate_factors(factors, allow_none=False)
        if all(canonical):
            decision = ALLOW
            reason = reason if reason else "all gate factors valid"
        else:
            decision = BLOCK
            failed = next(
                (name for name, value in zip(GATE_FACTORS_ORDER, canonical) if not value),
                "unknown",
            )
            reason = reason if reason else f"gate factor '{failed}' invalid"
        return GateAuditEvent(
            gate_name=OVERALL_DECISION_GATE,
            decision=decision,
            reason=reason,
            gate_factors=canonical,
            invariant_checksum=compute_invariant_checksum(canonical),
        )

    def __repr__(self) -> str:  # pragma: no cover - 调试辅助
        return "CanaryAuditAdapter()"
