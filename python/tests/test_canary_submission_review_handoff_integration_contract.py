# -*- coding: utf-8 -*-
"""
Canary Submission Review Handoff Integration 契约（新增 Contract：CanarySubmissionPackage → 人工审核交接）。

把既有 CanarySubmissionPackage（Phase 11-N）接入人工审核交接边界。本阶段只新增一个 Contract 集成层，
不实现真实审核平台、自动批准或外部赏金提交。

目标链：
    CanarySubmissionPackage -> CanarySubmissionReviewHandoffRequest -> CanarySubmissionReviewHandoffResult

原则：
  - 复用既有 CanarySubmissionPackage（frozen dataclass / Fail-Closed / duck typing）；
    不重新生成或改写报告。
  - review handoff 只是交接判定（HUMAN_REVIEW_REQUIRED / BLOCK），不执行真实审核。

禁止：新建 handoff 机制 / 直接 Finding() / 直接 FindingStore / 绕过 CanarySubmissionPackage /
进入真实审核平台 / 自动批准 / submit_bounty / IndependentVerifier / EvidenceStore / live target。

禁止：requests/httpx/socket/urllib / filesystem / Finding() / FindingStore / submit_bounty /
IndependentVerifier / EvidenceStore。

依赖方向（单向，禁止 Controller 直接 import canary_submission_review_handoff_integration）：
    Controller -> RuntimeBoundary -> CanarySubmissionReviewHandoffIntegrationAdapter ->
    CanarySubmissionReviewHandoffBoundary

事实 1（valid package → HUMAN_REVIEW_REQUIRED）：adapter.review_handoff(valid request) → HUMAN_REVIEW_REQUIRED。
事实 2（request is None → BLOCK）：adapter.review_handoff(None) → BLOCK。
事实 3（submission_package missing → BLOCK）：adapter.review_handoff(package=None request) → BLOCK。
事实 4（上游状态 BLOCK → BLOCK）：adapter.review_handoff(BLOCK package) → BLOCK。
事实 5（未知上游状态 → BLOCK）：adapter.review_handoff(UNKNOWN status package) → BLOCK。
事实 6（底层报告对象缺失 → BLOCK）：adapter.review_handoff(package=None report) → BLOCK。
事实 7（底层报告缺少 callable render_markdown → BLOCK）：adapter.review_handoff(report without render_markdown) → BLOCK。
事实 8（evidence_id 为空 → BLOCK）。
事实 9（target_identity 为空 → BLOCK）。
事实 10（scope 为空 → BLOCK）。
事实 11（adapter 能力边界显式缺失 → BLOCK）。
事实 12（Request 不可变）：CanarySubmissionReviewHandoffRequest 为 frozen dataclass。
事实 13（Result 不可变）：CanarySubmissionReviewHandoffResult 为 frozen dataclass。
事实 14（Controller 不直接 import canary_submission_review_handoff_integration）：Controller 不 import 本模块。
事实 15（RuntimeBoundary 单向依赖）：RuntimeBoundary import 本模块；Controller 不 import。
事实 16（RuntimeBoundary 委托）：RuntimeBoundary.prepare_canary_submission_review_handoff 委托 review_handoff。
事实 17（RuntimeBoundary 未接线 → BLOCK）。
事实 18（Controller 委托 RuntimeBoundary）。
事实 19（无 network / filesystem / Finding / Store / Verifier / 自动赏金提交）。

RED 证明（实现前运行）：
    ModuleNotFoundError: No module named 'axiom.brain.canary_submission_review_handoff_integration'
"""

import os
import re
import sys
import unittest
import inspect
from typing import Any

_CORE_SRC = os.path.join(
    os.path.dirname(os.path.abspath(__file__)), "..", "..", "packages", "core", "src",
)
if _CORE_SRC not in sys.path:
    sys.path.insert(0, _CORE_SRC)


def _strip_docstrings(source: str) -> str:
    """移除所有 triple-quote 字符串（docstring），仅保留代码文本避免 docstring 假阳性。"""
    return re.sub(r'""".*?"""', '', source, flags=re.S)


from axiom.brain.canary_submission_review_handoff_integration import (  # noqa: E402
    SUBMISSION_REVIEW_HANDOFF_REQUIRED,
    SUBMISSION_REVIEW_HANDOFF_BLOCKED,
    CanarySubmissionReviewHandoffRequest,
    CanarySubmissionReviewHandoffResult,
    CanarySubmissionReviewHandoffBoundary,
    CanarySubmissionReviewHandoffIntegrationAdapter,
)
from axiom.brain.canary_submission_package_integration import (  # noqa: E402
    CanarySubmissionPackage,
    SUBMISSION_PACKAGE_READY,
    SUBMISSION_PACKAGE_BLOCKED,
)
from axiom.brain.canary_runtime_boundary import CanaryRuntimeBoundary  # noqa: E402
from axiom.brain.canary_controller import CanaryController  # noqa: E402


# ---------------------------------------------------------------------------
# Synthetic fixtures（本地合成对象，不访问任何真实目标或外部服务）
# ---------------------------------------------------------------------------
class _ReportWithRender:
    """合成底层报告对象：提供可调用的 render_markdown()。"""

    def render_markdown(self) -> str:
        return "# Canary Submission Package\n\nrendered"


class _ReportWithoutRender:
    """合成底层报告对象：缺少可调用的 render_markdown()。"""

    title = "synthetic"


_NO_REPORT = object()


def _valid_package(
    evidence_id: str = "evidence-123",
    target_identity: str = "https://target.example/api",
    scope: str = "tenant-42::/users",
    package_status: str = SUBMISSION_PACKAGE_READY,
    report: Any = _NO_REPORT,
) -> Any:
    """构造一个合成 CanarySubmissionPackage。"""
    package_report = _ReportWithRender() if report is _NO_REPORT else report
    return CanarySubmissionPackage(
        evidence_id=evidence_id,
        target_identity=target_identity,
        scope=scope,
        package_status=package_status,
        package=package_report,
        reason="canary submission package prepared",
    )


def _request(submission_package: Any) -> Any:
    return CanarySubmissionReviewHandoffRequest(submission_package=submission_package)


class CanarySubmissionReviewHandoffAdapterContractTests(unittest.TestCase):
    """Canary Submission Review Handoff Integration 契约（adapter + boundary）。"""

    def setUp(self) -> None:
        self.boundary = CanarySubmissionReviewHandoffBoundary()

    # ---- 事实 1：valid package → HUMAN_REVIEW_REQUIRED ----
    def test_01_valid_allows_human_review_required(self) -> None:
        adapter = CanarySubmissionReviewHandoffIntegrationAdapter(
            canary_submission_review_handoff_capability_boundary=self.boundary
        )
        result = adapter.review_handoff(_request(_valid_package()))
        self.assertEqual(result.handoff_status, SUBMISSION_REVIEW_HANDOFF_REQUIRED)
        # 精确保保上游提交包与标识信息，不重新生成或改写报告。
        self.assertIsNotNone(result.submission_package)
        self.assertEqual(result.submission_package.evidence_id, "evidence-123")
        self.assertEqual(result.evidence_id, "evidence-123")
        self.assertEqual(result.target_identity, "https://target.example/api")
        self.assertEqual(result.scope, "tenant-42::/users")

    # ---- 事实 2：request is None → BLOCK ----
    def test_02_missing_request_blocks(self) -> None:
        adapter = CanarySubmissionReviewHandoffIntegrationAdapter(
            canary_submission_review_handoff_capability_boundary=self.boundary
        )
        result = adapter.review_handoff(None)
        self.assertEqual(result.handoff_status, SUBMISSION_REVIEW_HANDOFF_BLOCKED)

    # ---- 事实 3：submission_package missing → BLOCK ----
    def test_03_missing_submission_package_blocks(self) -> None:
        adapter = CanarySubmissionReviewHandoffIntegrationAdapter(
            canary_submission_review_handoff_capability_boundary=self.boundary
        )
        result = adapter.review_handoff(_request(submission_package=None))
        self.assertEqual(result.handoff_status, SUBMISSION_REVIEW_HANDOFF_BLOCKED)

    # ---- 事实 4：上游状态 BLOCK → BLOCK ----
    def test_04_upstream_block_status_blocks(self) -> None:
        adapter = CanarySubmissionReviewHandoffIntegrationAdapter(
            canary_submission_review_handoff_capability_boundary=self.boundary
        )
        result = adapter.review_handoff(_request(_valid_package(package_status=SUBMISSION_PACKAGE_BLOCKED)))
        self.assertEqual(result.handoff_status, SUBMISSION_REVIEW_HANDOFF_BLOCKED)

    # ---- 事实 5：未知上游状态 → BLOCK ----
    def test_05_unknown_upstream_status_blocks(self) -> None:
        adapter = CanarySubmissionReviewHandoffIntegrationAdapter(
            canary_submission_review_handoff_capability_boundary=self.boundary
        )
        result = adapter.review_handoff(_request(_valid_package(package_status="UNKNOWN")))
        self.assertEqual(result.handoff_status, SUBMISSION_REVIEW_HANDOFF_BLOCKED)

    # ---- 事实 6：底层报告对象缺失 → BLOCK ----
    def test_06_missing_report_object_blocks(self) -> None:
        adapter = CanarySubmissionReviewHandoffIntegrationAdapter(
            canary_submission_review_handoff_capability_boundary=self.boundary
        )
        result = adapter.review_handoff(_request(_valid_package(report=None)))
        self.assertEqual(result.handoff_status, SUBMISSION_REVIEW_HANDOFF_BLOCKED)

    # ---- 事实 7：底层报告缺少 callable render_markdown → BLOCK ----
    def test_07_report_without_callable_render_markdown_blocks(self) -> None:
        adapter = CanarySubmissionReviewHandoffIntegrationAdapter(
            canary_submission_review_handoff_capability_boundary=self.boundary
        )
        result = adapter.review_handoff(_request(_valid_package(report=_ReportWithoutRender())))
        self.assertEqual(result.handoff_status, SUBMISSION_REVIEW_HANDOFF_BLOCKED)

    # ---- 事实 8：evidence_id 为空 → BLOCK ----
    def test_08_empty_evidence_id_blocks(self) -> None:
        adapter = CanarySubmissionReviewHandoffIntegrationAdapter(
            canary_submission_review_handoff_capability_boundary=self.boundary
        )
        result = adapter.review_handoff(_request(_valid_package(evidence_id="")))
        self.assertEqual(result.handoff_status, SUBMISSION_REVIEW_HANDOFF_BLOCKED)

    # ---- 事实 9：target_identity 为空 → BLOCK ----
    def test_09_empty_target_identity_blocks(self) -> None:
        adapter = CanarySubmissionReviewHandoffIntegrationAdapter(
            canary_submission_review_handoff_capability_boundary=self.boundary
        )
        result = adapter.review_handoff(_request(_valid_package(target_identity="")))
        self.assertEqual(result.handoff_status, SUBMISSION_REVIEW_HANDOFF_BLOCKED)

    # ---- 事实 10：scope 为空 → BLOCK ----
    def test_10_empty_scope_blocks(self) -> None:
        adapter = CanarySubmissionReviewHandoffIntegrationAdapter(
            canary_submission_review_handoff_capability_boundary=self.boundary
        )
        result = adapter.review_handoff(_request(_valid_package(scope="")))
        self.assertEqual(result.handoff_status, SUBMISSION_REVIEW_HANDOFF_BLOCKED)

    # ---- 事实 11：adapter 能力边界显式缺失 → BLOCK ----
    def test_11_adapter_capability_explicitly_missing_blocks(self) -> None:
        adapter = CanarySubmissionReviewHandoffIntegrationAdapter(
            canary_submission_review_handoff_capability_boundary=None
        )
        result = adapter.review_handoff(_request(_valid_package()))
        self.assertEqual(result.handoff_status, SUBMISSION_REVIEW_HANDOFF_BLOCKED)

    # ---- 事实 12：Request 不可变 ----
    def test_12_request_immutable(self) -> None:
        req = CanarySubmissionReviewHandoffRequest(submission_package=_valid_package())
        with self.assertRaises(AttributeError):
            req.submission_package = None  # type: ignore[misc]

    # ---- 事实 13：Result 不可变 ----
    def test_13_result_immutable(self) -> None:
        adapter = CanarySubmissionReviewHandoffIntegrationAdapter(
            canary_submission_review_handoff_capability_boundary=self.boundary
        )
        result = adapter.review_handoff(_request(_valid_package()))
        with self.assertRaises(AttributeError):
            result.handoff_status = "BLOCK"  # type: ignore[misc]

    # ---- 事实 19（adapter 部分）：无 network / filesystem / Finding / Store / Verifier / bounty ----
    def test_19_no_external_calls(self) -> None:
        import axiom.brain.canary_submission_review_handoff_integration as m
        forbidden = {
            "requests", "httpx", "socket", "urllib",
            "os", "json", "Path",
            "Finding", "FindingStore", "EvidenceStore",
            "IndependentVerifier", "submit_bounty",
        }
        self.assertTrue(forbidden.isdisjoint(set(vars(m).keys())),
                        f"module leaked: {forbidden & set(vars(m).keys())}")
        code_only = _strip_docstrings(inspect.getsource(m))
        self.assertNotIn("open(", code_only, "module reads a file")
        self.assertNotIn(".verify(", code_only, "module calls verifier")
        self.assertNotIn(".promote(", code_only, "module calls promotion gate")
        self.assertNotIn("submit_bounty(", code_only, "module calls bounty submission")


class CanarySubmissionReviewHandoffRuntimeBoundaryContractTests(unittest.TestCase):
    """Canary Submission Review Handoff Integration 契约（RuntimeBoundary）。"""

    def setUp(self) -> None:
        self.boundary = CanarySubmissionReviewHandoffBoundary()

    # ---- 事实 16：RuntimeBoundary 委托 ----
    def test_16_runtime_boundary_delegates(self) -> None:
        rb = CanaryRuntimeBoundary(
            canary_submission_review_handoff_integration_adapter=CanarySubmissionReviewHandoffIntegrationAdapter(
                canary_submission_review_handoff_capability_boundary=self.boundary
            )
        )
        result = rb.prepare_canary_submission_review_handoff(_request(_valid_package()))
        self.assertEqual(result.handoff_status, SUBMISSION_REVIEW_HANDOFF_REQUIRED)

    # ---- 事实 17：RuntimeBoundary 未接线 → BLOCK ----
    def test_17_runtime_boundary_unwired_blocks(self) -> None:
        rb = CanaryRuntimeBoundary()
        result = rb.prepare_canary_submission_review_handoff(_request(_valid_package()))
        self.assertEqual(result.handoff_status, SUBMISSION_REVIEW_HANDOFF_BLOCKED)


class CanarySubmissionReviewHandoffControllerContractTests(unittest.TestCase):
    """Canary Submission Review Handoff Integration 契约（Controller）。"""

    def setUp(self) -> None:
        self.boundary = CanarySubmissionReviewHandoffBoundary()
        self.rb = CanaryRuntimeBoundary(
            canary_submission_review_handoff_integration_adapter=CanarySubmissionReviewHandoffIntegrationAdapter(
                canary_submission_review_handoff_capability_boundary=self.boundary
            )
        )

    # ---- 事实 14：Controller 不直接 import canary_submission_review_handoff_integration ----
    def test_14_controller_no_direct_import(self) -> None:
        import axiom.brain.canary_controller as c
        leaked = {
            "canary_submission_review_handoff_integration",
            "CanarySubmissionReviewHandoffAdapter",
            "CanarySubmissionReviewHandoffIntegrationAdapter",
            "CanarySubmissionReviewHandoffResult",
            "CanarySubmissionReviewHandoffRequest",
            "CanarySubmissionReviewHandoffBoundary",
        }
        self.assertTrue(leaked.isdisjoint(set(vars(c).keys())),
                        f"controller has direct import: {leaked & set(vars(c).keys())}")

    # ---- 事实 15：RuntimeBoundary 单向依赖 ----
    def test_15_runtime_boundary_one_way_dependency(self) -> None:
        import axiom.brain.canary_runtime_boundary as rb
        import axiom.brain.canary_controller as c
        self.assertIn("CanarySubmissionReviewHandoffIntegrationAdapter", set(vars(rb).keys()),
                      "runtime boundary must import canary_submission_review_handoff_integration (one-way)")
        self.assertNotIn("canary_submission_review_handoff_integration", set(vars(c).keys()),
                      "controller must NOT import canary_submission_review_handoff_integration")

    # ---- 事实 18：Controller 委托 RuntimeBoundary ----
    def test_18_controller_delegates_runtime_boundary(self) -> None:
        controller = CanaryController(runtime_boundary=self.rb)
        result = controller.prepare_canary_submission_review_handoff(_request(_valid_package()))
        self.assertEqual(result.handoff_status, SUBMISSION_REVIEW_HANDOFF_REQUIRED)


if __name__ == "__main__":
    unittest.main()
