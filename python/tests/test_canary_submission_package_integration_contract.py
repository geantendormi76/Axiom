# -*- coding: utf-8 -*-
"""
Canary Submission Package Integration 契约（Phase 11-N = Canary Submission Package Integration Contract）。

复用已有 BountySubmissionPackage（reporting/models.py，package engine）与 submission boundary 模式：
CanarySubmissionPreparationResult -> CanarySubmissionPackageRequest -> CanarySubmissionPackage。

本阶段定位：Submission Package Contract（把提交准备结果装配为提交包契约，仅生成
CanarySubmissionPackage，携带既有 BountySubmissionPackage package engine 产物）。
本阶段不是：进入真实 bounty submission / 调用 submit_bounty() / 创建 Finding /
写入 FindingStore / 进入真实验证 / 修改 PromotionGate / 修改 IndependentVerifier / 触碰 real canary。

架构意图：把 CanarySubmissionPreparationResult 连接到 CanarySubmissionPackage（IntegrationAdapter ->
Existing Capability Boundary）。复用 BountySubmissionPackage package engine（frozen dataclass /
Fail-Closed / duck typing）；不新建 Submission Engine / 不重新设计 package engine。

目标链：
  CanarySubmissionPreparationResult -> CanarySubmissionPackageRequest -> CanarySubmissionPackage。

禁止：进入真实 bounty submission / 调用 submit_bounty() / 创建 Finding / 写入 FindingStore /
进入真实验证 / 修改 PromotionGate / 修改 IndependentVerifier / 触碰 real canary execution /
绕过 CanarySubmissionPackageBoundary / live target / 真实运行时执行。

禁止：requests/httpx/socket/urllib / filesystem / Finding() / FindingStore / submit_bounty /
PromotionGate / IndependentVerifier / authorized_canary.json。

依赖方向（单向，禁止 Controller 直接 import canary_submission_package_integration）：
    Controller -> RuntimeBoundary -> CanarySubmissionPackageIntegrationAdapter -> CanarySubmissionPackageBoundary

事实 1（valid preparation result → SUBMISSION_PACKAGE_READY）：
    adapter.prepare_package(request with valid preparation result) → SUBMISSION_PACKAGE_READY。
事实 2（request missing → BLOCK）：adapter.prepare_package(None) → BLOCK。
事实 3（preparation result missing → BLOCK）：adapter.prepare_package(request with preparation_result=None) → BLOCK。
事实 4（preparation result not ready → BLOCK）：adapter.prepare_package(request with BLOCK preparation result) → BLOCK。
事实 5（capability unavailable → BLOCK）：adapter 未配 CanarySubmissionPackageBoundary → BLOCK。
事实 6（frozen immutable）：CanarySubmissionPackage 为 frozen dataclass，赋值抛 AttributeError。
事实 7（Controller 不直接 import canary_submission_package_integration）：Controller 不 import 本模块。
事实 8（RuntimeBoundary 单向依赖）：RuntimeBoundary import 本模块；Controller 不 import。
事实 9（RuntimeBoundary 委托）：RuntimeBoundary.prepare_canary_submission_package 委托 prepare_package。
事实 10（RuntimeBoundary 未接线 → BLOCK）：RuntimeBoundary 未配 adapter → BLOCK。
事实 11（Controller 委托）：Controller.prepare_canary_submission_package 委托 RuntimeBoundary。
事实 12（复用既有 package engine）：本模块复用 BountySubmissionPackage（reporting/models.py）；
        不新建独立 Submission Engine / package engine。
事实 13（无 network）：本模块不 import requests/httpx/socket/urllib。
事实 14（无 filesystem）：本模块不 import os/json/Path；源码无 open(。
事实 15（不创建 Finding）：本模块不 import findings；源码无 Finding(。
事实 16（不访问 FindingStore）：本模块不引用 FindingStore。
事实 17（不提交 bounty）：本模块不引用 submit_bounty / 不修改 PromotionGate / IndependentVerifier。
事实 18（复用 package capability 产物）：result.package 为 BountySubmissionPackage 实例（可 render_markdown）。

RED 证明（实现前运行）：
    ModuleNotFoundError: No module named 'axiom.brain.canary_submission_package_integration'
"""

import os
import re
import sys
import inspect
import unittest
from typing import Any

_CORE_SRC = os.path.join(
    os.path.dirname(os.path.abspath(__file__)), "..", "..", "packages", "core", "src",
)
if _CORE_SRC not in sys.path:
    sys.path.insert(0, _CORE_SRC)


def _strip_docstrings(source: str) -> str:
    """移除所有 triple-quote 字符串（docstring），仅保留代码文本避免 docstring 假阳性。"""
    return re.sub(r'""".*?"""', '', source, flags=re.S)


from axiom.brain.canary_submission_package_integration import (  # noqa: E402
    SUBMISSION_PACKAGE_READY_STATUS,
    SUBMISSION_PACKAGE_BLOCKED,
    CanarySubmissionPackageIntegrationAdapter,
    CanarySubmissionPackageRequest,
    CanarySubmissionPackage,
)
from axiom.brain.canary_submission_preparation_integration import (  # noqa: E402
    SUBMISSION_PREPARATION_READY_STATUS,
    SUBMISSION_PREPARATION_BLOCKED,
    CanarySubmissionPreparationRequest,
    CanarySubmissionPreparationResult,
)
from axiom.reporting.models import BountySubmissionPackage  # noqa: E402
from axiom.brain.canary_runtime_boundary import CanaryRuntimeBoundary  # noqa: E402
from axiom.brain.canary_controller import CanaryController  # noqa: E402


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------
def _preparation_result(status: str = SUBMISSION_PREPARATION_READY_STATUS) -> Any:
    return CanarySubmissionPreparationResult(
        evidence_id="canary-submission-preparation-evidence-0001",
        target_identity="https://example.com",
        scope="https://example.com/*",
        preparation_status=status,
        reason="canary submission preparation prepared",
    )


def _request(preparation_result: Any) -> Any:
    return CanarySubmissionPackageRequest(
        preparation_result=preparation_result,
    )


class CanarySubmissionPackageIntegrationAdapterContractTests(unittest.TestCase):
    """Canary Submission Package Integration 契约。"""

    # ---- 事实 1：valid preparation result → SUBMISSION_PACKAGE_READY ----
    def test_01_valid_allows_ready(self) -> None:
        adapter = CanarySubmissionPackageIntegrationAdapter()
        result = adapter.prepare_package(_request(_preparation_result()))
        self.assertEqual(result.package_status, SUBMISSION_PACKAGE_READY_STATUS)
        self.assertIsNotNone(result.evidence_id)

    # ---- 事实 2：request missing → BLOCK ----
    def test_02_missing_request_blocks(self) -> None:
        adapter = CanarySubmissionPackageIntegrationAdapter()
        result = adapter.prepare_package(None)
        self.assertEqual(result.package_status, SUBMISSION_PACKAGE_BLOCKED)

    # ---- 事实 3：preparation result missing → BLOCK ----
    def test_03_missing_preparation_blocks(self) -> None:
        adapter = CanarySubmissionPackageIntegrationAdapter()
        result = adapter.prepare_package(_request(preparation_result=None))
        self.assertEqual(result.package_status, SUBMISSION_PACKAGE_BLOCKED)

    # ---- 事实 4：preparation result not ready → BLOCK ----
    def test_04_unprepared_blocks(self) -> None:
        adapter = CanarySubmissionPackageIntegrationAdapter()
        result = adapter.prepare_package(_request(_preparation_result(status=SUBMISSION_PREPARATION_BLOCKED)))
        self.assertEqual(result.package_status, SUBMISSION_PACKAGE_BLOCKED)

    # ---- 事实 5：capability unavailable → BLOCK ----
    def test_05_capability_unavailable_blocks(self) -> None:
        adapter = CanarySubmissionPackageIntegrationAdapter(
            canary_submission_package_capability_boundary=None
        )
        result = adapter.prepare_package(_request(_preparation_result()))
        self.assertEqual(result.package_status, SUBMISSION_PACKAGE_BLOCKED)

    # ---- 事实 6：frozen immutable ----
    def test_06_frozen_immutable(self) -> None:
        adapter = CanarySubmissionPackageIntegrationAdapter()
        result = adapter.prepare_package(_request(_preparation_result()))
        with self.assertRaises(AttributeError):
            result.package_status = "BLOCK"  # type: ignore[misc]

    # ---- 事实 7：Controller 不直接 import canary_submission_package_integration ----
    def test_07_controller_no_direct_import(self) -> None:
        import axiom.brain.canary_controller as c
        leaked = {"canary_submission_package_integration",
                  "CanarySubmissionPackageIntegrationAdapter",
                  "CanarySubmissionPackage"}
        self.assertTrue(leaked.isdisjoint(set(vars(c).keys())),
                        f"controller has canary_submission_package_integration import: "
                        f"{leaked & set(vars(c).keys())}")

    # ---- 事实 8：RuntimeBoundary 单向依赖 ----
    def test_08_runtime_boundary_one_way_dependency(self) -> None:
        import axiom.brain.canary_runtime_boundary as rb
        import axiom.brain.canary_controller as c
        self.assertIn("CanarySubmissionPackageIntegrationAdapter", set(vars(rb).keys()),
                      "runtime boundary must import canary_submission_package_integration (one-way)")
        self.assertNotIn("canary_submission_package_integration", set(vars(c).keys()),
                      "controller must NOT import canary_submission_package_integration")

    # ---- 事实 9：RuntimeBoundary 委托 ----
    def test_09_runtime_boundary_delegates(self) -> None:
        boundary = CanaryRuntimeBoundary(
            canary_submission_package_integration_adapter=CanarySubmissionPackageIntegrationAdapter()
        )
        result = boundary.prepare_canary_submission_package(_request(_preparation_result()))
        self.assertEqual(result.package_status, SUBMISSION_PACKAGE_READY_STATUS)

    # ---- 事实 10：RuntimeBoundary 未接线 → BLOCK ----
    def test_10_runtime_boundary_unwired_blocks(self) -> None:
        boundary = CanaryRuntimeBoundary()
        result = boundary.prepare_canary_submission_package(_request(_preparation_result()))
        self.assertEqual(result.package_status, SUBMISSION_PACKAGE_BLOCKED)

    # ---- 事实 11：Controller 委托 ----
    def test_11_controller_delegates(self) -> None:
        controller = CanaryController(
            runtime_boundary=CanaryRuntimeBoundary(
                canary_submission_package_integration_adapter=CanarySubmissionPackageIntegrationAdapter()
            )
        )
        result = controller.prepare_canary_submission_package(_request(_preparation_result()))
        self.assertEqual(result.package_status, SUBMISSION_PACKAGE_READY_STATUS)

    # ---- 事实 12：复用既有 package engine（不新建独立 Submission Engine）----
    def test_12_reuses_existing_package_engine(self) -> None:
        import axiom.brain.canary_submission_package_integration as m
        self.assertIn("BountySubmissionPackage", set(vars(m).keys()),
                      "module must reuse existing BountySubmissionPackage package engine")
        code_only = _strip_docstrings(inspect.getsource(m))
        # 唯一对 package engine 的调用必须是构造既有 BountySubmissionPackage（不新建引擎类）。
        self.assertIn("BountySubmissionPackage(", code_only,
                      "module must construct existing BountySubmissionPackage (reuse engine)")
        self.assertNotIn("SubmissionEngine", set(vars(m).keys()), "module defines its own SubmissionEngine")

    # ---- 事实 13：无 network ----
    def test_13_no_network(self) -> None:
        import axiom.brain.canary_submission_package_integration as m
        forbidden = {"requests", "httpx", "socket", "urllib"}
        self.assertTrue(forbidden.isdisjoint(set(vars(m).keys())),
                        f"module network leaked: {forbidden & set(vars(m).keys())}")

    # ---- 事实 14：无 filesystem ----
    def test_14_no_filesystem(self) -> None:
        import axiom.brain.canary_submission_package_integration as m
        for mod in ("os", "json", "Path"):
            self.assertNotIn(mod, set(vars(m).keys()), f"module imports {mod} (filesystem)")
        code_only = _strip_docstrings(inspect.getsource(m))
        self.assertNotIn("open(", code_only, "module reads a file")
        self.assertNotIn("authorized_canary.json", code_only,
                         "module references configs/local/authorized_canary.json in code")

    # ---- 事实 15：不创建 Finding ----
    def test_15_no_finding(self) -> None:
        import axiom.brain.canary_submission_package_integration as m
        self.assertNotIn("findings", set(vars(m).keys()), "module imports findings")
        code_only = _strip_docstrings(inspect.getsource(m))
        self.assertNotIn("Finding(", code_only, "module creates Finding() directly")
        self.assertNotIn("FindingStore", code_only, "module references FindingStore")

    # ---- 事实 16：不访问 FindingStore ----
    def test_16_no_finding_store(self) -> None:
        import axiom.brain.canary_submission_package_integration as m
        code_only = _strip_docstrings(inspect.getsource(m))
        self.assertNotIn("FindingStore", code_only, "module accesses FindingStore")
        self.assertNotIn("Finding(", code_only, "module creates Finding() directly")

    # ---- 事实 17：不提交 bounty / 不修改 PromotionGate / IndependentVerifier ----
    def test_17_no_bounty(self) -> None:
        import axiom.brain.canary_submission_package_integration as m
        forbidden = {"requests", "httpx", "socket", "urllib", "submit_bounty"}
        self.assertTrue(forbidden.isdisjoint(set(vars(m).keys())),
                        f"module bounty leaked: {forbidden & set(vars(m).keys())}")
        code_only = _strip_docstrings(inspect.getsource(m))
        self.assertNotIn("submit_bounty(", code_only, "module calls external bounty submission")
        self.assertNotIn("PromotionGate", code_only, "module references PromotionGate")
        self.assertNotIn("IndependentVerifier", code_only, "module references IndependentVerifier")

    # ---- 事实 18：复用 package capability 产物（result.package 为 BountySubmissionPackage）----
    def test_18_package_is_bounty_submission_package(self) -> None:
        adapter = CanarySubmissionPackageIntegrationAdapter()
        result = adapter.prepare_package(_request(_preparation_result()))
        self.assertIsInstance(result.package, BountySubmissionPackage,
                              "result.package must reuse existing BountySubmissionPackage engine")
        # 复用 package engine 的渲染能力（不重新设计）。
        markdown = result.package.render_markdown()
        self.assertIn("Bug Bounty Vulnerability Submission", markdown)

    # ---- Gap 1：真实 finding 经准备结果传播 → compose_from_finding 装配真实提交包 ----
    def test_19_real_finding_propagates_to_package(self) -> None:
        """【Gap 1】preparation result 携带真实 FindingRecord → package 复用
        BountySubmissionPackage.compose_from_finding（真实标题/PoC/trace，非占位）。"""
        from axiom.findings.models import FindingRecord, Severity, TraceStep, Verdict

        finding = FindingRecord(
            finding_id="FINDING-GAP1",
            verdict=Verdict.CONFIRMED,
            fingerprint="fp:authorization:orders_service:gap1",
            title="BOLA: 订单导出端点跨租户越权泄露",
            description="d",
            root_cause="服务端控制器缺少租户属主校验",
            severity=Severity.HIGH,
            poc_code="curl -s -i 'https://api.example.test/api/v1/orders/99901'",
            endpoint_refs=["GET:/api/v1/orders/99901"],
            evidence_refs=["ev:phys:99901"],
            trace=[TraceStep("sink", "routes/orders.js", 42, "exportOrder", "物理越权泄露")],
        )
        prep = CanarySubmissionPreparationResult(
            evidence_id="EV-GAP1",
            target_identity="GET:/api/v1/orders/99901",
            scope="https://example.com/*",
            preparation_status=SUBMISSION_PREPARATION_READY_STATUS,
            reason="canary submission preparation prepared",
            finding=finding,
        )
        result = CanarySubmissionPackageIntegrationAdapter().prepare_package(_request(prep))
        self.assertEqual(result.package_status, SUBMISSION_PACKAGE_READY_STATUS)
        pkg = result.package
        # 复用 compose_from_finding：真实标题 / PoC / trace（非占位）。
        self.assertEqual(pkg.title, "BOLA: 订单导出端点跨租户越权泄露")
        self.assertEqual(pkg.poc_code, "curl -s -i 'https://api.example.test/api/v1/orders/99901'")
        self.assertEqual(pkg.asset, "GET:/api/v1/orders/99901")
        self.assertEqual(pkg.endpoint, "/api/v1/orders/99901")
        self.assertTrue(pkg.trace)
        self.assertIn("ev:phys:99901", pkg.evidence_summary)
        md = pkg.render_markdown()
        self.assertNotIn("Program Trace: (none)", md)
        self.assertIn("curl -s -i 'https://api.example.test/api/v1/orders/99901'", md)

    # ---- Gap 1：无 finding → 既有占位装配（向后兼容）----
    def test_20_missing_finding_keeps_placeholder_backward_compatible(self) -> None:
        """【Gap 1】preparation result 无 finding（缺省 None）→ 保持既有占位装配。"""
        adapter = CanarySubmissionPackageIntegrationAdapter()
        result = adapter.prepare_package(_request(_preparation_result()))
        self.assertEqual(result.package_status, SUBMISSION_PACKAGE_READY_STATUS)
        self.assertIn("Canary Submission Package for", result.package.title)


if __name__ == "__main__":
    unittest.main()
