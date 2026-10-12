# -*- coding: utf-8 -*-
"""
Authorized Canary Execution Preparation 边界（Phase 9-C）。

在 CanaryAuthorizationReceipt 与未来 Real Canary Execution 之间建立最小执行准备层：
CanaryAuthorizationReceipt -> CanaryExecutionPreparationBoundary -> CanaryExecutionPlan。

本阶段只生成执行计划，不执行 Canary、不访问真实目标。

依赖方向（单向）：
    Controller -> RuntimeBoundary -> CanaryExecutionPreparationBoundary

严格限制：
  - 不执行 Canary；不访问真实目标；不做网络请求；不读取 filesystem。
  - 不创建 Finding；不访问 FindingStore；不调用 PromotionGate；不调用 IndependentVerifier；不提交 bounty。
  - 不新增新 Boundary；不提前进入 Real Canary Execution。

Fail-Closed（evaluate）：
  - 缺 canary_authorization_receipt → BLOCK。
  - authorization_status != CANARY_AUTHORIZATION_GRANTED_STATUS → BLOCK。
  - target_identity 缺失 → BLOCK。
  - scope 缺失 → BLOCK。
  - expiration 缺失 → BLOCK。
ALLOW（返回 CanaryExecutionPlan，preparation_status=PREPARATION_READY）：
  - 四者齐全 → 仅生成执行计划（透传 target_identity / scope / expiration）。

禁止：import findings / FindingStore / PromotionGate / IndependentVerifier / EvidenceBinding；
调用 PromotionGate.promote() / check_promotable() / IndependentVerifier.verify()；
执行 Canary；创建真实 Finding；调用 bounty API；触网；读 filesystem。
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any


# 执行准备就绪状态。
PREPARATION_READY = "PREPARATION_READY"

# 未就绪 / 失败状态。
PREPARATION_BLOCKED = "BLOCK"

# 授权就绪状态常量（透传 CanaryAuthorizationReceipt.authorization_status，来自 Phase 9-B）。
CANARY_AUTHORIZATION_GRANTED_STATUS = "CANARY_AUTHORIZATION_READY"

# Fail-Closed 原因。
_MISSING_AUTHORIZATION_REASON = "missing canary authorization receipt"
_NOT_GRANTED_REASON = "canary authorization not granted"
_MISSING_IDENTITY_REASON = "missing canary target identity"
_MISSING_SCOPE_REASON = "missing canary scope"
_MISSING_EXPIRATION_REASON = "missing canary expiration"


@dataclass(frozen=True)
class CanaryExecutionPreparationRequest:
    """执行准备请求（frozen，禁止外部修改）。"""

    canary_authorization_receipt: Any
    target_identity: str = ""
    scope: str = ""
    expiration: str = ""


@dataclass(frozen=True)
class CanaryExecutionPlan:
    """执行计划（frozen，禁止外部修改）。"""

    target_identity: str
    scope: str
    expiration: str
    preparation_status: str
    reason: str


class CanaryExecutionPreparationBoundary:
    """Authorized Canary Execution Preparation 边界（Fail-Closed）。

    __slots__ 限制实例属性，禁止外部新增属性。
    """

    __slots__ = ()

    def evaluate(self, canary_authorization_receipt: Any) -> CanaryExecutionPlan:
        """执行准备：CanaryAuthorizationReceipt → CanaryExecutionPlan。

        Fail-Closed：
          - 缺 canary_authorization_receipt → BLOCK。
          - authorization_status != CANARY_AUTHORIZATION_GRANTED_STATUS → BLOCK。
          - target_identity / scope / expiration 任一缺失 → BLOCK。
        ALLOW：四者齐全 → PREPARATION_READY（仅生成执行计划，不执行 Canary）。
        """
        # A. authorization receipt 缺失 → BLOCK。
        if canary_authorization_receipt is None:
            return self._block(_MISSING_AUTHORIZATION_REASON)
        # B. status != CANARY_AUTHORIZATION_GRANTED → BLOCK。
        if getattr(canary_authorization_receipt, "authorization_status", "") != CANARY_AUTHORIZATION_GRANTED_STATUS:
            return self._block(f"{_NOT_GRANTED_REASON}: {getattr(canary_authorization_receipt, 'authorization_status', '')}")
        # C. target_identity 缺失 → BLOCK。
        target_identity = getattr(canary_authorization_receipt, "target_identity", "")
        if not target_identity:
            return self._block(_MISSING_IDENTITY_REASON)
        # D. scope 缺失 → BLOCK。
        scope = getattr(canary_authorization_receipt, "scope", "")
        if not scope:
            return self._block(_MISSING_SCOPE_REASON)
        # E. expiration 缺失 → BLOCK。
        expiration = getattr(canary_authorization_receipt, "expiration", "")
        if not expiration:
            return self._block(_MISSING_EXPIRATION_REASON)
        # F. ALLOW：四者齐全 → PREPARATION_READY（仅生成执行计划，不执行 Canary / 不访问真实目标 / 不触网 / 不读 filesystem）。
        return CanaryExecutionPlan(
            target_identity=str(target_identity),
            scope=str(scope),
            expiration=str(expiration),
            preparation_status=PREPARATION_READY,
            reason="canary execution plan prepared for existing authorized target",
        )

    @staticmethod
    def _block(reason: str) -> CanaryExecutionPlan:
        """Fail-Closed：构造一个 BLOCK 执行计划。"""
        return CanaryExecutionPlan(
            target_identity="",
            scope="",
            expiration="",
            preparation_status=PREPARATION_BLOCKED,
            reason=reason,
        )
