# -*- coding: utf-8 -*-
"""
Canary Submission Package Integration：CanarySubmissionPreparationResult → CanarySubmissionPackage（Phase 11-N）。

复用已有 BountySubmissionPackage（reporting/models.py，package engine）与 submission boundary 模式：
CanarySubmissionPreparationResult -> CanarySubmissionPackageRequest -> CanarySubmissionPackage。

本阶段定位：Submission Package Contract（把提交准备结果装配为提交包契约，仅生成
CanarySubmissionPackage，携带既有 BountySubmissionPackage package engine 产物）。
本阶段不是：进入真实 bounty submission / 调用 submit_bounty() / 创建 Finding /
写入 FindingStore / 进入真实验证 / 修改 PromotionGate / 修改 IndependentVerifier / 触碰 real canary。

架构意图：把 CanarySubmissionPreparationResult 连接到 CanarySubmissionPackage（IntegrationAdapter ->
Existing Capability Boundary）。复用 BountySubmissionPackage package engine（frozen dataclass /
Fail-Closed / duck typing）；不新建 Submission Engine / 不重新设计 package engine。

原则：
  - 复用 BountySubmissionPackage package engine（frozen dataclass / Fail-Closed / duck typing）；
    不新建 Submission Engine / 真实提交器 / 不重新设计 package engine。
  - 不复制 Phase 11-M CanarySubmissionPreparationBoundary 的 Fail-Closed 判定；
    通过 duck typing 复用 CanarySubmissionPackageBoundary.prepare_package（不新建 package 引擎）。
  - 不重新授权：preparation result 已在上游生成（Phase 11-M）；本阶段不重新授权、不新增
    authorization 字段、不复制 scope/identity 校验。

目标链：
  CanarySubmissionPreparationResult -> CanarySubmissionPackageRequest -> CanarySubmissionPackage。

禁止：进入真实 bounty submission / 调用 submit_bounty() / 创建 Finding / 写入 FindingStore /
进入真实验证 / 修改 PromotionGate / 修改 IndependentVerifier / 触碰 real canary execution /
绕过 CanarySubmissionPackageBoundary / live target / 真实运行时执行。

禁止：requests/httpx/socket/urllib / filesystem / Finding() / FindingStore / submit_bounty /
PromotionGate / IndependentVerifier / authorized_canary.json。

依赖方向（单向，禁止 Controller 直接 import canary_submission_package_integration）：
    Controller -> RuntimeBoundary -> CanarySubmissionPackageIntegrationAdapter -> CanarySubmissionPackageBoundary
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from axiom.reporting.models import BountySubmissionPackage  # 复用既有 package engine（Phase 11-N 允许）
from axiom.brain.canary_submission_preparation_integration import (  # 复用 Phase 11-M 提交准备结果契约
    SUBMISSION_PREPARATION_READY_STATUS,
    CanarySubmissionPreparationResult,
)

# 提交包状态。
SUBMISSION_PACKAGE_READY = "SUBMISSION_PACKAGE_READY"
SUBMISSION_PACKAGE_READY_STATUS = SUBMISSION_PACKAGE_READY
SUBMISSION_PACKAGE_BLOCKED = "BLOCK"

# Fail-Closed 原因。
_MISSING_REQUEST_REASON = "missing canary submission package request"
_MISSING_PREPARATION_REASON = "missing canary submission preparation result"
_NOT_READY_REASON = "canary submission preparation result not ready"
_UNAVAILABLE_REASON = "canary submission package capability unavailable"

_UNSET = object()


@dataclass(frozen=True)
class CanarySubmissionPackageRequest:
    """Canary Submission Package Request（frozen）：携带上游 CanarySubmissionPreparationResult。

    仅承载上游提交准备结果；不新增 authorization / scope / identity 字段（不重新授权）。
    """

    preparation_result: Any = _UNSET


@dataclass(frozen=True)
class CanarySubmissionPackage:
    """Canary Submission Package（frozen）：提交包契约。

    status ∈ {"BLOCK", "SUBMISSION_PACKAGE_READY"}。
    package 为既有 BountySubmissionPackage package engine 产物（复用，不重新设计）。
    """

    evidence_id: str
    target_identity: str
    scope: str
    package_status: str = ""  # "BLOCK" | "SUBMISSION_PACKAGE_READY"
    package: Any = _UNSET  # BountySubmissionPackage 实例（复用既有 package engine）
    reason: str = ""


class CanarySubmissionPackageBoundary:
    """CanarySubmissionPreparationResult → CanarySubmissionPackage 装配（复用 BountySubmissionPackage）。

    Fail-Closed：preparation result 缺失 / 非 SUBMISSION_PREPARATION_READY → BLOCK。
    """

    __slots__ = ()

    def prepare_package(self, preparation_result: Any) -> CanarySubmissionPackage:
        """将 CanarySubmissionPreparationResult 装配为 CanarySubmissionPackage。

        Fail-Closed：preparation result 缺失 / 非 SUBMISSION_PREPARATION_READY → BLOCK。
        """
        if preparation_result is None:
            return self._block(_MISSING_PREPARATION_REASON)
        if getattr(preparation_result, "preparation_status", "") != SUBMISSION_PREPARATION_READY_STATUS:
            return self._block(
                f"{_NOT_READY_REASON}: {getattr(preparation_result, 'preparation_status', '')}"
            )
        # 复用既有 BountySubmissionPackage package engine（不重新设计）：
        # 由上游准备结果确定性装配，仅透传 evidence_id / target_identity / scope。
        package = BountySubmissionPackage(
            title=f"Canary Submission Package for {getattr(preparation_result, 'evidence_id', '')}",
            severity="HIGH",
            asset=str(getattr(preparation_result, "evidence_id", "")),
            endpoint=str(getattr(preparation_result, "target_identity", "")),
            attack_class="authorization",
            root_cause=str(getattr(preparation_result, "reason", "") or "Canary submission package prepared"),
            poc_code="",
            step_by_step_poc=[],
            security_impact="Canary submission package assembled from verified preparation result.",
            remediation="Implement strict tenant ownership and access control verification before resolving object identifiers.",
            evidence_summary=f"Evidence references: {getattr(preparation_result, 'evidence_id', '')}",
            target_scope=str(getattr(preparation_result, "scope", "")),
            trace=[],
        )
        return CanarySubmissionPackage(
            evidence_id=str(getattr(preparation_result, "evidence_id", "")),
            target_identity=str(getattr(preparation_result, "target_identity", "")),
            scope=str(getattr(preparation_result, "scope", "")),
            package_status=SUBMISSION_PACKAGE_READY,
            package=package,
            reason="canary submission package prepared for existing authorized preparation result",
        )

    # ------------------------------------------------------------------
    # 内部辅助（Fail-Closed）
    # ------------------------------------------------------------------
    def _block(self, reason: str) -> CanarySubmissionPackage:
        """Fail-Closed：构造一个 BLOCK submission package。"""
        return CanarySubmissionPackage(
            evidence_id="",
            target_identity="",
            scope="",
            package_status=SUBMISSION_PACKAGE_BLOCKED,
            package=None,
            reason=reason,
        )


class CanarySubmissionPackageIntegrationAdapter:
    """Canary Submission Package IntegrationAdapter（Fail-Closed）。

    IntegrationAdapter -> Existing Capability Boundary（duck typing 复用
    CanarySubmissionPackageBoundary.prepare_package）。
    """

    __slots__ = ("_canary_submission_package_capability_boundary",)

    def __init__(
        self,
        canary_submission_package_capability_boundary=_UNSET,
    ) -> None:
        # 缺省复用已有 CanarySubmissionPackageBoundary（Phase 11-N）：无参构造即具备提交包集成能力；
        # 显式 None 才禁用（Fail-Closed BLOCK，见 test_05）。
        if canary_submission_package_capability_boundary is _UNSET:
            self._canary_submission_package_capability_boundary = (
                CanarySubmissionPackageBoundary()
            )
        else:
            self._canary_submission_package_capability_boundary = (
                canary_submission_package_capability_boundary
            )

    def prepare_package(self, request: Any) -> CanarySubmissionPackage:
        """装配 CanarySubmissionPackage。

        Fail-Closed：request 缺失 / preparation result 缺失 / 非 READY / capability 不可用 → BLOCK。
        """
        if request is None:
            return self._block(_MISSING_REQUEST_REASON)
        preparation_result = getattr(request, "preparation_result", None)
        if preparation_result is None or preparation_result is _UNSET:
            return self._block(_MISSING_PREPARATION_REASON)
        capability = self._canary_submission_package_capability_boundary
        if capability is None:
            return self._block(_UNAVAILABLE_REASON)
        return capability.prepare_package(preparation_result)

    # ------------------------------------------------------------------
    # 内部辅助（Fail-Closed）
    # ------------------------------------------------------------------
    def _block(self, reason: str) -> CanarySubmissionPackage:
        """Fail-Closed：构造一个 BLOCK submission package。"""
        return CanarySubmissionPackage(
            evidence_id="",
            target_identity="",
            scope="",
            package_status=SUBMISSION_PACKAGE_BLOCKED,
            package=None,
            reason=reason,
        )
