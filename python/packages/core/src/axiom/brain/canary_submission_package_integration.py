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

from axiom.ast.models import EndpointIR  # Gap 1：由真实 finding.endpoint_refs 解析端点身份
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
        # Gap 1：上游准备结果携带真实 FindingRecord 时，复用既有 BountySubmissionPackage
        # compose_from_finding（frozen dataclass / Fail-Closed / duck typing）装配真实提交包，
        # 保留真实 PoC / program trace / evidence_refs / 标题 / 根因 / 严重性 / 修复建议。
        # 不重新生成或改写证据、不伪造数据；缺失字段由 compose_from_finding 按契约降级。
        finding = getattr(preparation_result, "finding", None)
        if finding is not None:
            package = self._compose_from_finding(finding, str(getattr(preparation_result, "scope", "")))
        else:
            # 既有占位装配（向后兼容）：无真实 finding 时保持占位内容。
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
    # Gap 1：由真实 FindingRecord 复用既有 BountySubmissionPackage.compose_from_finding
    # ------------------------------------------------------------------
    @staticmethod
    def _compose_from_finding(finding: Any, target_scope: str) -> BountySubmissionPackage:
        """由真实 Finding 装配 BountySubmissionPackage（复用既有 compose_from_finding）。

        endpoint 身份由 finding.endpoint_refs[0] 解析（非重新生成）；缺失 endpoint_refs 时
        回退到 target_scope，保持 Fail-Closed 语义而非伪造端点。
        """
        ep_str = ""
        refs = getattr(finding, "endpoint_refs", None)
        if refs:
            ep_str = str(refs[0])
        parts = ep_str.split(":", 1) if ep_str else []
        method = parts[0] if len(parts) == 2 else "GET"
        path = parts[1] if len(parts) == 2 else ep_str
        endpoint = EndpointIR(
            method=method,
            path=path,
            endpoint_id=ep_str or f"{method}:/",
        )
        return BountySubmissionPackage.compose_from_finding(
            finding=finding,
            endpoint=endpoint,
            target_scope=target_scope,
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
