# -*- coding: utf-8 -*-
"""
Gate Adapter 适配层外壳（Real Gate Adapter Wiring）。

职责边界（对齐 AT28 冻结方案 / PHASE6-CANARY-MINIMAL-VERTICAL-SLICE-DESIGN.md）：

    CanaryController
          |
          v
    Adapter Layer  ← 本模块：5 个 GateAdapter 外壳
          |
          +-- AuthorizationGateAdapter  -> 委托 scope.CanaryAuthorizationRecord
          |
          +-- ScopeGateAdapter          -> 委托 scope.RoEEnforcementGate (host scope)
          |
          +-- RoEGateAdapter            -> 委托 scope.RoEEnforcementGate (method/engagement)
          |
          +-- VerificationGateAdapter   -> 委托 gates.verification.IndependentVerifier
          |
          +-- PromotionGateAdapter      -> 委托 gates.verification.PromotionGate

Adapter 是适配层而非规则层：
    - 只调用已有组件，不复制 gate 规则（不复制 host normalize / domain matching /
      method whitelist / destructive check / schema 校验）。
    - 不修改 verdict（PromotionGateAdapter 只读委托 is_promotable；
      VerificationGateAdapter 委托的 IndependentVerifier 只改 .verification 不改 .verdict）。
    - 不创建 authorization（AuthorizationGateAdapter 使用注入的 record，不 load 文件）。
    - 不访问网络 / 不写文件（仅 import 已有组件的类型与函数，不 import socket/http/urllib）。
    - 不执行 runner（不 import run_targeted_audit）。

Fail-Closed：所有 backing capability 默认 None；缺失时返回 GateDecision(passed=False)。

依赖方向：
    canary_gate_adapters -> canary_contracts (GateAdapter) -> canary_controller
    canary_gate_adapters -> axiom.brain.scope
    canary_gate_adapters -> axiom.gates.verification
canary_controller 不反向 import 本模块（adapter_bundle 经 duck typing 消费），无循环依赖。

本模块不进入 Execution Runner / 物理网络 / Live Canary。
"""
from __future__ import annotations

from typing import Any, Optional

from axiom.brain.canary_contracts import GateAdapter
from axiom.brain.canary_controller import GateContext, GateDecision
from axiom.brain.scope import (
    AuthorizationPrerequisiteError,
    OutOfScopeError,
    RoEEnforcementGate,
    CanaryAuthorizationRecord,
    ResearchScope,
    _assert_authorization_in_effect_window,
)
from axiom.gates.verification import IndependentVerifier, PromotionGate, VerificationVerdict


def _fail(gate: str, reason: str) -> GateDecision:
    """Fail-Closed：构造一个 BLOCK 判定。"""
    return GateDecision(gate=gate, passed=False, reason=reason)


class AuthorizationGateAdapter(GateAdapter):
    """授权适配层：把 CanaryAuthorizationRecord 的宿主覆盖 + 生效窗口映射为 GateDecision。

    委托（不复制）：
      - 宿主覆盖：CanaryAuthorizationRecord.is_valid_for(host)
      - 生效窗口 [authorized_at, valid_until]：scope._assert_authorization_in_effect_window
    """

    __slots__ = ("_record",)

    def __init__(self, record: Optional[CanaryAuthorizationRecord] = None) -> None:
        # backing 默认 None → Fail-Closed；不 load configs/local/authorized_canary.json。
        self._record = record

    def evaluate(self, context: GateContext) -> GateDecision:
        if self._record is None:
            return _fail("authorization", "no authorization record configured (fail-closed)")
        try:
            _assert_authorization_in_effect_window(self._record)
        except AuthorizationPrerequisiteError as exc:
            return _fail("authorization", f"authorization not in effect window: {exc}")
        if not self._record.is_valid_for(context.target):
            return _fail(
                "authorization",
                f"authorization record does not cover host '{context.target}'",
            )
        return GateDecision(
            gate="authorization",
            passed=True,
            reason=f"authorization '{self._record.authorization_id}' covers '{context.target}'",
        )


class ScopeGateAdapter(GateAdapter):
    """范围适配层：把 host scope 检查映射为 GateDecision。

    委托（不复制 host normalize / domain matching）：
      - RoEEnforcementGate.assert_allowed(target, "GET", scope)
    """

    __slots__ = ("_scope",)

    def __init__(self, scope: Optional[ResearchScope] = None) -> None:
        self._scope = scope

    def evaluate(self, context: GateContext) -> GateDecision:
        if self._scope is None:
            return _fail("scope", "no research scope configured (fail-closed)")
        # 边界转换：target（裸主机）-> URL（assert_allowed 经 urlparse 取 host）。
        try:
            RoEEnforcementGate.assert_allowed(f"http://{context.target}", "GET", self._scope)
        except (OutOfScopeError, ValueError) as exc:
            return _fail("scope", f"host outside authorized scope: {exc}")
        return GateDecision(
            gate="scope",
            passed=True,
            reason=f"host '{context.target}' is within authorized scope",
        )


class RoEGateAdapter(GateAdapter):
    """交战规则适配层：把 method / engagement enforcement 映射为 GateDecision。

    委托（不复制 method whitelist / destructive check）：
      - RoEEnforcementGate.assert_allowed(target, context.method, scope)

    注意：与 ScopeGateAdapter 共用唯一规则源 RoEEnforcementGate（允许）。
    """

    __slots__ = ("_scope",)

    def __init__(self, scope: Optional[ResearchScope] = None) -> None:
        self._scope = scope

    def evaluate(self, context: GateContext) -> GateDecision:
        if self._scope is None:
            return _fail("roe", "no research scope configured (fail-closed)")
        # 边界转换：target（裸主机）-> URL（assert_allowed 经 urlparse 取 host）。
        try:
            RoEEnforcementGate.assert_allowed(f"http://{context.target}", context.method, self._scope)
        except (OutOfScopeError, ValueError) as exc:
            return _fail("roe", f"RoE violation: {exc}")
        return GateDecision(
            gate="roe",
            passed=True,
            reason=f"method '{context.method}' is within RoE for '{context.target}'",
        )


class VerificationGateAdapter(GateAdapter):
    """独立复核适配层：把 IndependentVerifier 的复核判定映射为 GateDecision。

    委托（不复制复核逻辑）：
      - verifier.verify(finding, originator_id) -> VerificationResult
      - passed == (verdict in {VERIFIED, CORRECTED})

    IndependentVerifier 只改 finding.verification，不改 finding.verdict。
    """

    __slots__ = ("_verifier",)

    def __init__(self, verifier: Optional[Any] = None) -> None:
        # 显式注入 IndependentVerifier / FreshSandboxVerifier（duck typing：任何带 .verify 的对象）。
        self._verifier = verifier

    def evaluate(self, context: GateContext) -> GateDecision:
        if self._verifier is None or not hasattr(self._verifier, "verify"):
            return _fail("verification", "no verifier configured (fail-closed)")
        finding = context.finding
        if finding is None:
            return _fail("verification", "no finding to verify (fail-closed)")
        # Fail-Closed：缺失 originator_id 时原样传 None，交由 IndependentVerifier
        # 独立门禁拦截；不静默生成替代身份（不再回退为 "unknown-originator"）。
        originator_id = context.metadata.get("originator_id")
        try:
            result = self._verifier.verify(finding=finding, originator_id=originator_id)
        except Exception as exc:  # noqa: BLE001 - Fail-Closed：复核异常即拒绝
            return _fail("verification", f"verification error: {exc}")
        verdict = getattr(result, "verdict", None)
        approved = getattr(verdict, "value", verdict) in (
            VerificationVerdict.VERIFIED.value,
            VerificationVerdict.CORRECTED.value,
        )
        if not approved:
            return _fail(
                "verification",
                f"independent verification not approved (verdict: {getattr(verdict, 'value', verdict)})",
            )
        return GateDecision(
            gate="verification",
            passed=True,
            reason="independently verified with reproducible evidence",
        )


class PromotionGateAdapter(GateAdapter):
    """晋级适配层：把 PromotionGate.is_promotable 映射为 GateDecision。

    须显式注入 PromotionGate（禁止默认实例化）；缺失 → Fail-Closed BLOCK。
    只读委托 is_promotable，不修改 verdict、不执行晋级边（promote）。
    """

    __slots__ = ("_promotion_gate",)

    def __init__(self, promotion_gate: Optional[Any] = None) -> None:
        self._promotion_gate = promotion_gate

    def evaluate(self, context: GateContext) -> GateDecision:
        if self._promotion_gate is None:
            return _fail("promotion", "no PromotionGate injected (fail-closed)")
        finding = context.finding
        if finding is None:
            return _fail("promotion", "no finding to promote (fail-closed)")
        is_promotable = self._promotion_gate.is_promotable(finding)
        if not is_promotable:
            errors = self._promotion_gate.check_promotable(finding)
            return _fail(
                "promotion",
                "finding not promotable: " + "; ".join(errors),
            )
        return GateDecision(
            gate="promotion",
            passed=True,
            reason="finding meets all promotion prerequisites",
        )


# 5 个 GateAdapter 外壳的命名注册（供 adapter_bundle 构造与文档引用）。
GATE_ADAPTERS: tuple[type, ...] = (
    AuthorizationGateAdapter,
    ScopeGateAdapter,
    RoEGateAdapter,
    VerificationGateAdapter,
    PromotionGateAdapter,
)
