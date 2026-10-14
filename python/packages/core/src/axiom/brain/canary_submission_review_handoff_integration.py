# -*- coding: utf-8 -*-
"""
Canary Submission Review Handoff Integration：CanarySubmissionPackage → 人工审核交接边界（新增 Contract）。

把既有 CanarySubmissionPackage（Phase 11-N）接入人工审核交接边界。本阶段只新增一个 Contract 集成层，
不实现真实审核平台、自动批准或外部赏金提交。

目标链：
    CanarySubmissionPackage -> CanarySubmissionReviewHandoffRequest -> CanarySubmissionReviewHandoffResult

复用既有 CanarySubmissionPackage（frozen dataclass / Fail-Closed / duck typing）；不重新生成或改写报告。

本阶段定位：Review Handoff Contract（只读上游提交包，判定是否进入人工审核；只产生交接结果）。
本阶段不是：确证漏洞 / 人工已批准 / 赏金资格已成立 / 报告已提交 / 进入真实 bounty submission。

Fail-Closed（handoff）：
  - request is None → BLOCK。
  - submission_package missing → BLOCK。
  - package_status != SUBMISSION_PACKAGE_READY → BLOCK。
  - evidence_id / target_identity / scope 任一为空 → BLOCK。
  - 底层报告对象 missing → BLOCK。
  - 底层报告对象缺少可调用的 render_markdown() → BLOCK。
  - capability 不可用 → BLOCK。
ALLOW（HUMAN_REVIEW_REQUIRED）：
  - valid CanarySubmissionPackage（status == SUBMISSION_PACKAGE_READY 且标识非空且底层报告可调
    render_markdown()）→ 精确保保上游提交包与标识信息，不重新生成或改写报告。

HUMAN_REVIEW_REQUIRED 语义：只表示等待人类审核；不表示漏洞已确证、人工已批准、赏金资格已成立或
报告已提交。

禁止：requests/httpx/socket/urllib / filesystem / Finding() / FindingStore / submit_bounty /
IndependentVerifier / EvidenceStore / 真实审核平台 / 自动批准 / 真实网络请求。

依赖方向（单向，禁止 Controller 直接 import canary_submission_review_handoff_integration）：
    Controller -> RuntimeBoundary -> CanarySubmissionReviewHandoffIntegrationAdapter ->
    CanarySubmissionReviewHandoffBoundary
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any

# 提交包就绪状态（透传 CanarySubmissionPackage.package_status，来自 Phase 11-N）。
from axiom.brain.canary_submission_package_integration import (  # noqa: E402
    SUBMISSION_PACKAGE_READY_STATUS,
)

# 交接状态。
SUBMISSION_REVIEW_HANDOFF_REQUIRED = "HUMAN_REVIEW_REQUIRED"
SUBMISSION_REVIEW_HANDOFF_REQUIRED_STATUS = SUBMISSION_REVIEW_HANDOFF_REQUIRED
SUBMISSION_REVIEW_HANDOFF_BLOCKED = "BLOCK"

# Fail-Closed 原因。
_MISSING_REQUEST_REASON = "missing canary submission review handoff request"
_MISSING_PACKAGE_REASON = "missing canary submission package"
_NOT_READY_REASON = "canary submission package not ready"
_MISSING_IDENTITY_REASON = "canary submission package identity fields empty"
_MISSING_REPORT_REASON = "canary submission package underlying report missing"
_NO_RENDER_REASON = "canary submission package underlying report has no callable render_markdown"
_UNAVAILABLE_REASON = "canary submission review handoff capability unavailable"

_UNSET = object()


@dataclass(frozen=True)
class CanarySubmissionReviewHandoffRequest:
    """Canary submission review handoff 请求（frozen，禁止外部修改）：携带上游 CanarySubmissionPackage。

    仅承载上游提交包；不重新生成或改写报告。
    """

    submission_package: Any = _UNSET


@dataclass(frozen=True)
class CanarySubmissionReviewHandoffResult:
    """Canary submission review handoff 结果（frozen，禁止外部修改）。

    handoff_status ∈ {"BLOCK", "HUMAN_REVIEW_REQUIRED"}。
    submission_package 为上游 CanarySubmissionPackage（精确保保，不改写）。
    """

    handoff_status: str
    submission_package: Any
    evidence_id: str
    target_identity: str
    scope: str
    reason: str


class CanarySubmissionReviewHandoffBoundary:
    """CanarySubmissionPackage → 人工审核交接结果（只读上游提交包，不重新生成或改写报告）。

    Fail-Closed：submission_package 缺失 / 非 SUBMISSION_PACKAGE_READY / 标识为空 /
    底层报告缺失 / 底层报告无 callable render_markdown() → BLOCK。
    """

    __slots__ = ()

    def review_handoff(self, submission_package: Any) -> CanarySubmissionReviewHandoffResult:
        """将 CanarySubmissionPackage 装配为人工审核交接结果（Fail-Closed，只读上游提交包）。

        - submission_package 缺失 → BLOCK。
        - package_status != SUBMISSION_PACKAGE_READY → BLOCK。
        - evidence_id / target_identity / scope 任一为空 → BLOCK。
        - 底层报告对象缺失 → BLOCK。
        - 底层报告对象缺少可调用的 render_markdown() → BLOCK。
        ALLOW：valid CanarySubmissionPackage → HUMAN_REVIEW_REQUIRED，
              精确保保上游提交包与标识信息，不重新生成或改写报告。
        """
        if submission_package is None:
            return self._block(_MISSING_PACKAGE_REASON)
        if getattr(submission_package, "package_status", "") != SUBMISSION_PACKAGE_READY_STATUS:
            return self._block(
                f"{_NOT_READY_REASON}: {getattr(submission_package, 'package_status', '')}"
            )
        evidence_id = str(getattr(submission_package, "evidence_id", ""))
        target_identity = str(getattr(submission_package, "target_identity", ""))
        scope = str(getattr(submission_package, "scope", ""))
        if not evidence_id or not target_identity or not scope:
            return self._block(_MISSING_IDENTITY_REASON)
        # 底层报告对象（复用既有 BountySubmissionPackage package engine 产物）。
        report = getattr(submission_package, "package", None)
        if report is None:
            return self._block(_MISSING_REPORT_REASON)
        render_markdown = getattr(report, "render_markdown", None)
        if not callable(render_markdown):
            return self._block(_NO_RENDER_REASON)
        # ALLOW：只读上游提交包，精确保保上游提交包与标识信息，不重新生成或改写报告。
        # HUMAN_REVIEW_REQUIRED 只表示等待人类审核；不表示漏洞已确证 / 人工已批准 /
        # 赏金资格已成立 / 报告已提交。
        return CanarySubmissionReviewHandoffResult(
            handoff_status=SUBMISSION_REVIEW_HANDOFF_REQUIRED,
            submission_package=submission_package,
            evidence_id=evidence_id,
            target_identity=target_identity,
            scope=scope,
            reason="canary submission package ready for human review handoff",
        )

    # ------------------------------------------------------------------
    # 内部辅助（Fail-Closed）
    # ------------------------------------------------------------------
    def _block(self, reason: str) -> CanarySubmissionReviewHandoffResult:
        """Fail-Closed：构造一个 BLOCK 交接结果。"""
        return CanarySubmissionReviewHandoffResult(
            handoff_status=SUBMISSION_REVIEW_HANDOFF_BLOCKED,
            submission_package=None,
            evidence_id="",
            target_identity="",
            scope="",
            reason=reason,
        )


class CanarySubmissionReviewHandoffIntegrationAdapter:
    """Canary submission review handoff IntegrationAdapter（Fail-Closed）。

    IntegrationAdapter -> Existing Capability Boundary（duck typing 复用
    CanarySubmissionReviewHandoffBoundary.review_handoff）。
    """

    __slots__ = ("_canary_submission_review_handoff_capability_boundary",)

    def __init__(
        self,
        canary_submission_review_handoff_capability_boundary=_UNSET,
    ) -> None:
        # 缺省复用已有 CanarySubmissionReviewHandoffBoundary（无参构造即具备交接集成能力）；
        # 显式 None 才禁用（Fail-Closed BLOCK，见 test_11）。
        if canary_submission_review_handoff_capability_boundary is _UNSET:
            self._canary_submission_review_handoff_capability_boundary = (
                CanarySubmissionReviewHandoffBoundary()
            )
        else:
            self._canary_submission_review_handoff_capability_boundary = (
                canary_submission_review_handoff_capability_boundary
            )

    def review_handoff(self, request: Any) -> CanarySubmissionReviewHandoffResult:
        """CanarySubmissionReviewHandoffRequest -> CanarySubmissionReviewHandoffResult（Fail-Closed）。

        - request is None → BLOCK。
        - submission_package missing → BLOCK。
        - capability 不可用 → BLOCK。
        ALLOW：valid request → 委托 CanarySubmissionReviewHandoffBoundary.review_handoff。
        """
        if request is None:
            return self._block(_MISSING_REQUEST_REASON)
        submission_package = getattr(request, "submission_package", None)
        if submission_package is None or submission_package is _UNSET:
            return self._block(_MISSING_PACKAGE_REASON)
        capability = self._canary_submission_review_handoff_capability_boundary
        if capability is None:
            return self._block(_UNAVAILABLE_REASON)
        return capability.review_handoff(submission_package)

    # ------------------------------------------------------------------
    # 内部辅助（Fail-Closed）
    # ------------------------------------------------------------------
    def _block(self, reason: str) -> CanarySubmissionReviewHandoffResult:
        """Fail-Closed：构造一个 BLOCK 交接结果。"""
        return CanarySubmissionReviewHandoffResult(
            handoff_status=SUBMISSION_REVIEW_HANDOFF_BLOCKED,
            submission_package=None,
            evidence_id="",
            target_identity="",
            scope="",
            reason=reason,
        )
