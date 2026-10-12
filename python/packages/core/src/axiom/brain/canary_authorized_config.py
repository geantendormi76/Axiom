# -*- coding: utf-8 -*-
"""
Authorized Canary Configuration 边界（Phase 9-B）。

在真实漏洞赏金执行前建立授权准备层：
RealPromotionExecutionResult → AuthorizedCanaryPreparationBoundary → CanaryAuthorizationReceipt。

本阶段只建立授权准备契约，不进入真实 live canary 执行。

依赖方向（单向）：
    Controller -> RuntimeBoundary -> AuthorizedCanaryPreparationBoundary

严格限制：
  - 不修改 findings/models.py / gates/* / verifier/* / audit/* / EvidenceBinding / PromotionGate。
  - 不直接创建 Finding；不访问 FindingStore；不 submit bounty；不访问真实目标；不做网络请求。
  - 不复制 HumanAuthorization 逻辑；不新增治理 Boundary。

Fail-Closed（evaluate）：
  - 缺 real_promotion_execution_result → BLOCK。
  - status != EXECUTION_ACCEPTED → BLOCK。
  - authorized_canary_config 缺失 → BLOCK。
  - target_identity 缺失 → BLOCK。
  - scope 缺失 → BLOCK。
  - expiration 缺失 → BLOCK。
ALLOW（返回 CanaryAuthorizationReceipt，authorization_status=CANARY_AUTHORIZATION_READY）：
  - 显式 authorized canary config 存在；target_identity / scope / expiration 齐全。

禁止：import findings / FindingStore / PromotionGate / IndependentVerifier / EvidenceBinding；
调用 PromotionGate.promote() / check_promotable() / IndependentVerifier.verify()；
创建真实 Finding；调用 bounty API；触网；读 filesystem。
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any


# 授权准备就绪状态（透传 authorized canary config）。
CANARY_AUTHORIZATION_READY = "CANARY_AUTHORIZATION_READY"

# 未就绪 / 失败状态。
CANARY_AUTHORIZATION_BLOCKED = "BLOCK"

# 授权就绪状态常量（透传 real_promotion_execution_result.execution_status）。
EXECUTION_ACCEPTED_STATUS = "EXECUTION_ACCEPTED"

# Fail-Closed 原因。
_MISSING_EXECUTION_REASON = "missing real promotion execution result"
_NOT_EXECUTED_REASON = "real promotion not accepted"
_MISSING_CONFIG_REASON = "missing authorized canary config"
_MISSING_IDENTITY_REASON = "missing authorized canary target identity"
_MISSING_SCOPE_REASON = "missing authorized canary scope"
_MISSING_EXPIRATION_REASON = "missing authorized canary expiration"


@dataclass(frozen=True)
class AuthorizedCanaryConfig:
    """显式授权 canary 配置（frozen，禁止外部修改）。"""

    target_identity: str
    scope: str
    expiration: str


@dataclass(frozen=True)
class CanaryAuthorizationReceipt:
    """授权准备回执（frozen，禁止外部修改）。"""

    target_identity: str
    scope: str
    expiration: str
    authorization_status: str
    reason: str


class AuthorizedCanaryPreparationBoundary:
    """Authorized Canary Configuration 边界（Fail-Closed）。

    __slots__ 限制实例属性，禁止外部新增属性。
    """

    __slots__ = ("_authorized_canary_config",)

    def __init__(self, authorized_canary_config: Any = None) -> None:
        self._authorized_canary_config = authorized_canary_config

    def evaluate(self, real_promotion_execution_result: Any) -> CanaryAuthorizationReceipt:
        """授权准备：RealPromotionExecutionResult → CanaryAuthorizationReceipt。

        Fail-Closed：
          - 缺 real_promotion_execution_result → BLOCK。
          - status != EXECUTION_ACCEPTED → BLOCK。
          - authorized_canary_config 缺失 → BLOCK。
          - target_identity / scope / expiration 任一缺失 → BLOCK。
        ALLOW：四者齐全 → CANARY_AUTHORIZATION_READY。
        """
        # A. execution result 缺失 → BLOCK。
        if real_promotion_execution_result is None:
            return self._block(_MISSING_EXECUTION_REASON)
        # B. status != EXECUTION_ACCEPTED → BLOCK。
        if getattr(real_promotion_execution_result, "execution_status", "") != EXECUTION_ACCEPTED_STATUS:
            return self._block(f"{_NOT_EXECUTED_REASON}: {getattr(real_promotion_execution_result, 'execution_status', '')}")
        # C. authorized_canary_config 缺失 → BLOCK。
        config = self._authorized_canary_config
        if config is None:
            return self._block(_MISSING_CONFIG_REASON)
        # D. target_identity 缺失 → BLOCK。
        target_identity = getattr(config, "target_identity", "")
        if not target_identity:
            return self._block(_MISSING_IDENTITY_REASON)
        # E. scope 缺失 → BLOCK。
        scope = getattr(config, "scope", "")
        if not scope:
            return self._block(_MISSING_SCOPE_REASON)
        # F. expiration 缺失 → BLOCK。
        expiration = getattr(config, "expiration", "")
        if not expiration:
            return self._block(_MISSING_EXPIRATION_REASON)
        # G. ALLOW：四者齐全 → CANARY_AUTHORIZATION_READY（仅透传 config，不创建 Finding / 不触网 / 不读 filesystem）。
        return CanaryAuthorizationReceipt(
            target_identity=str(target_identity),
            scope=str(scope),
            expiration=str(expiration),
            authorization_status=CANARY_AUTHORIZATION_READY,
            reason="authorized canary configuration prepared for existing target",
        )

    @staticmethod
    def _block(reason: str) -> CanaryAuthorizationReceipt:
        """Fail-Closed：构造一个 BLOCK 授权准备回执。"""
        return CanaryAuthorizationReceipt(
            target_identity="",
            scope="",
            expiration="",
            authorization_status=CANARY_AUTHORIZATION_BLOCKED,
            reason=reason,
        )
