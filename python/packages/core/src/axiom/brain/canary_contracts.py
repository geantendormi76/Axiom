# -*- coding: utf-8 -*-
"""
GateAdapter 适配层协议（Adapter Layer Protocol）。

定位：
    GateAdapter 是「适配层」而非「规则层」。它把已有门禁组件（scope.py /
    verification.py / PromotionGate）的判定结果映射为 CanaryController 可消费的
    GateDecision，自身不复制任何 gate 规则、不创建 authorization、不访问网络、
    不写文件、不修改 verdict。

依赖方向：
    canary_contracts -> canary_controller（仅引用 GateContext / GateDecision 类型）。
    canary_controller 不反向 import 本模块，因此无循环依赖。

若 GateContext / GateDecision 已定义于 canary_controller 且不可移动，本模块保持兼容、
不重复定义（事实：仅做类型引用）。
"""
from __future__ import annotations

from typing import TYPE_CHECKING, Protocol, runtime_checkable

if TYPE_CHECKING:
    from axiom.brain.canary_controller import GateContext, GateDecision


@runtime_checkable
class GateAdapter(Protocol):
    """单个 gate 的适配层契约：把 backing capability 的判定映射为 GateDecision。

    语义（对齐 AT28 冻结方案）：
      - evaluate(context) -> GateDecision
      - backing capability 缺失（未注入）-> GateDecision(passed=False) Fail-Closed。
      - 只委托已有能力，不复制 gate 规则，不修改 verdict。
    """

    def evaluate(self, context: "GateContext") -> "GateDecision":  # noqa: D401
        """按固定 gate 责任把 backing capability 判定映射为 GateDecision。"""
        ...
