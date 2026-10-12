# -*- coding: utf-8 -*-
"""
Canary Execution Integration 契约（Phase 11-G = Canary Execution Integration Contract）。

复用已有 CanaryExecutionBoundary / CanaryExecutionAdapter（Phase 9-D）：
CanaryExecutionPlan → CanaryExecutionRequest → CanaryExecutionResult。

本阶段定位：Execution Contract（仅生成 CanaryExecutionResult，不执行 Canary）。
本阶段不是：Real Canary Execution。

原则：
  - 复用已有 CanaryExecutionAdapter（不新建 execution planner / 不新建 runner /
    不新建 scheduler / 不新建 network layer）。
  - 不复制 Phase 9-D CanaryExecutionAdapter 的 Fail-Closed 判定；
    通过 duck typing 复用 CanaryExecutionAdapter.generate（不新建 planner/runner/scheduler/network）。
  - 不重新授权：Execution Planning 已在上游完成（Phase 11-F）；本阶段不重新授权、
    不新增 authorization 字段、不复制 scope/identity 校验。

目标链：
  CanaryExecutionPlan → CanaryExecutionRequest → CanaryExecutionResult。

禁止：新建 execution planner / 新建 runner / 新建 scheduler / 新建 network layer / 绕过
CanaryExecutionAdapter / 进入 Real Canary Execution / browser execution / real payload execution /
PromotionGate.promote() / IndependentVerifier.verify() / BountySubmissionPackage / live target。

禁止：requests/httpx/socket/urllib / filesystem / Finding() / FindingStore / submit_bounty /
PromotionGate / IndependentVerifier / authorized_canary.json。

依赖方向（单向，禁止 Controller 直接 import canary_execution_integration）：
    Controller → RuntimeBoundary → CanaryExecutionIntegrationAdapter → CanaryExecutionAdapter

事实 1（valid execution plan → EXECUTION_READY）：adapter.execute(request with prepared plan) → EXECUTION_READY。
事实 2（request missing → BLOCK）：adapter.execute(None) → BLOCK。
事实 3（execution plan missing → BLOCK）：adapter.execute(request with plan=None) → BLOCK。
事实 4（execution plan not prepared → BLOCK）：adapter.execute(request with unprepared plan) → BLOCK。
事实 5（execution adapter unavailable → BLOCK）：adapter 未配 CanaryExecutionAdapter → BLOCK。
事实 6（frozen immutable）：CanaryExecutionResult 为 frozen dataclass，赋值抛 AttributeError。
事实 7（Controller 不直接 import canary_execution_integration）：Controller 不 import 本模块。
事实 8（RuntimeBoundary 单向依赖）：RuntimeBoundary import 本模块；Controller 不 import。
事实 9（RuntimeBoundary 委托）：RuntimeBoundary.prepare_canary_execution_integration 委托 execute。
事实 10（RuntimeBoundary 未接线 → BLOCK）：RuntimeBoundary 未配 adapter → BLOCK。
事实 11（无 execution）：本模块不 import execution runner / scheduler；源码无 execute(。
事实 12（无 network）：本模块不 import requests/httpx/socket/urllib。
事实 13（无 filesystem）：本模块不 import os/json/Path；源码无 open(。
事实 14（不创建 Finding）：本模块不 import findings；源码无 Finding(。
事实 15（不访问 FindingStore）：本模块不引用 FindingStore。
事实 16（不提交 bounty）：本模块不引用 submit_bounty / BountySubmissionPackage。

RED 证明（实现前运行）：
    ModuleNotFoundError: No module named 'axiom.brain.canary_execution_integration'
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


from axiom.brain.canary_execution_integration import (  # noqa: E402
    EXECUTION_READY_STATUS,
    EXECUTION_BLOCKED,
    CanaryExecutionIntegrationAdapter,
    CanaryExecutionResult,
)
from axiom.brain.canary_authorized_config import CanaryAuthorizationReceipt  # noqa: E402
from axiom.brain.canary_execution_preparation import CanaryExecutionPreparationBoundary  # noqa: E402
from axiom.brain.canary_runtime_boundary import CanaryRuntimeBoundary  # noqa: E402
from axiom.brain.canary_controller import CanaryController  # noqa: E402


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------
def _receipt(authorization_status: str = "CANARY_AUTHORIZATION_READY") -> Any:
    return CanaryAuthorizationReceipt(
        target_identity="https://example.com",
        scope="https://example.com/*",
        expiration="2030-01-01T00:00:00Z",
        authorization_status=authorization_status,
        reason="",
    )


def _request(canary_execution_plan: Any) -> Any:
    from axiom.brain.canary_execution_integration import CanaryExecutionRequest
    return CanaryExecutionRequest(canary_execution_plan=canary_execution_plan)


class CanaryExecutionIntegrationAdapterContractTests(unittest.TestCase):
    """Canary Execution Integration 契约。"""

    def setUp(self) -> None:
        # 复用已有 CanaryExecutionPreparationBoundary（Phase 9-C）生成执行计划。
        self.preparation_boundary = CanaryExecutionPreparationBoundary()

    def _prepared_plan(self) -> Any:
        return self.preparation_boundary.evaluate(_receipt())

    def _unprepared_plan(self) -> Any:
        return self.preparation_boundary.evaluate(_receipt(authorization_status="CANARY_AUTHORIZATION_BLOCKED"))

    # ---- 事实 1：valid execution plan → EXECUTION_READY ----
    def test_01_valid_allows_ready(self) -> None:
        adapter = CanaryExecutionIntegrationAdapter()
        result = adapter.execute(_request(self._prepared_plan()))
        self.assertEqual(result.execution_status, EXECUTION_READY_STATUS)
        self.assertIsNotNone(result.execution_result_ref)

    # ---- 事实 2：request missing → BLOCK ----
    def test_02_missing_request_blocks(self) -> None:
        adapter = CanaryExecutionIntegrationAdapter()
        result = adapter.execute(None)
        self.assertEqual(result.execution_status, EXECUTION_BLOCKED)

    # ---- 事实 3：execution plan missing → BLOCK ----
    def test_03_missing_plan_blocks(self) -> None:
        adapter = CanaryExecutionIntegrationAdapter()
        result = adapter.execute(_request(canary_execution_plan=None))
        self.assertEqual(result.execution_status, EXECUTION_BLOCKED)

    # ---- 事实 4：execution plan not prepared → BLOCK ----
    def test_04_unprepared_plan_blocks(self) -> None:
        adapter = CanaryExecutionIntegrationAdapter()
        result = adapter.execute(_request(self._unprepared_plan()))
        self.assertEqual(result.execution_status, EXECUTION_BLOCKED)

    # ---- 事实 5：execution adapter unavailable → BLOCK ----
    def test_05_adapter_unavailable_blocks(self) -> None:
        adapter = CanaryExecutionIntegrationAdapter(canary_execution_adapter=None)
        result = adapter.execute(_request(self._prepared_plan()))
        self.assertEqual(result.execution_status, EXECUTION_BLOCKED)

    # ---- 事实 6：frozen immutable ----
    def test_06_frozen_immutable(self) -> None:
        adapter = CanaryExecutionIntegrationAdapter()
        result = adapter.execute(_request(self._prepared_plan()))
        with self.assertRaises(AttributeError):
            result.execution_status = "BLOCK"  # type: ignore[misc]

    # ---- 事实 7：Controller 不直接 import canary_execution_integration ----
    def test_07_controller_no_direct_import(self) -> None:
        import axiom.brain.canary_controller as c
        leaked = {"canary_execution_integration", "CanaryExecutionIntegrationAdapter",
                  "CanaryExecutionResult"}
        self.assertTrue(leaked.isdisjoint(set(vars(c).keys())),
                        f"controller has canary_execution_integration import: {leaked & set(vars(c).keys())}")

    # ---- 事实 8：RuntimeBoundary 单向依赖 ----
    def test_08_runtime_boundary_one_way_dependency(self) -> None:
        import axiom.brain.canary_runtime_boundary as rb
        import axiom.brain.canary_controller as c
        self.assertIn("CanaryExecutionIntegrationAdapter", set(vars(rb).keys()),
                      "runtime boundary must import canary_execution_integration (one-way)")
        self.assertNotIn("canary_execution_integration", set(vars(c).keys()),
                      "controller must NOT import canary_execution_integration")

    # ---- 事实 9：RuntimeBoundary 委托 ----
    def test_09_runtime_boundary_delegates(self) -> None:
        boundary = CanaryRuntimeBoundary(
            canary_execution_integration_adapter=CanaryExecutionIntegrationAdapter())
        result = boundary.prepare_canary_execution_integration(_request(self._prepared_plan()))
        self.assertEqual(result.execution_status, EXECUTION_READY_STATUS)

    # ---- 事实 10：RuntimeBoundary 未接线 → BLOCK ----
    def test_10_runtime_boundary_unwired_blocks(self) -> None:
        boundary = CanaryRuntimeBoundary()
        result = boundary.prepare_canary_execution_integration(_request(self._prepared_plan()))
        self.assertEqual(result.execution_status, EXECUTION_BLOCKED)

    # ---- 事实 11：无 execution ----
    def test_11_no_execution(self) -> None:
        import axiom.brain.canary_execution_integration as m
        code_only = _strip_docstrings(inspect.getsource(m))
        self.assertNotIn(".execute(", code_only, "module calls an execution runner")
        self.assertNotIn("runner", set(vars(m).keys()), "module imports execution runner")
        self.assertNotIn("scheduler", set(vars(m).keys()), "module imports scheduler")

    # ---- 事实 12：无 network ----
    def test_12_no_network(self) -> None:
        import axiom.brain.canary_execution_integration as m
        forbidden = {"requests", "httpx", "socket", "urllib"}
        self.assertTrue(forbidden.isdisjoint(set(vars(m).keys())),
                        f"module network leaked: {forbidden & set(vars(m).keys())}")

    # ---- 事实 13：无 filesystem ----
    def test_13_no_filesystem(self) -> None:
        import axiom.brain.canary_execution_integration as m
        for mod in ("os", "json", "Path"):
            self.assertNotIn(mod, set(vars(m).keys()), f"module imports {mod} (filesystem)")
        code_only = _strip_docstrings(inspect.getsource(m))
        self.assertNotIn("open(", code_only, "module reads a file")
        self.assertNotIn("authorized_canary.json", code_only,
                         "module references configs/local/authorized_canary.json in code")

    # ---- 事实 14：不创建 Finding ----
    def test_14_no_finding(self) -> None:
        import axiom.brain.canary_execution_integration as m
        self.assertNotIn("findings", set(vars(m).keys()), "module imports findings")
        code_only = _strip_docstrings(inspect.getsource(m))
        self.assertNotIn("Finding(", code_only, "module creates Finding() directly")
        self.assertNotIn("FindingStore", code_only, "module references FindingStore")

    # ---- 事实 15：不访问 FindingStore ----
    def test_15_no_finding_store(self) -> None:
        import axiom.brain.canary_execution_integration as m
        code_only = _strip_docstrings(inspect.getsource(m))
        self.assertNotIn("FindingStore", code_only, "module accesses FindingStore")
        self.assertNotIn("Finding(", code_only, "module creates Finding() directly")

    # ---- 事实 16：不提交 bounty ----
    def test_16_no_bounty(self) -> None:
        import axiom.brain.canary_execution_integration as m
        forbidden = {"requests", "httpx", "socket", "urllib", "submit_bounty"}
        self.assertTrue(forbidden.isdisjoint(set(vars(m).keys())),
                        f"module bounty leaked: {forbidden & set(vars(m).keys())}"
                        )
        code_only = _strip_docstrings(inspect.getsource(m))
        self.assertNotIn("submit_bounty(", code_only, "module calls external bounty submission")
        self.assertNotIn("BountySubmissionPackage", code_only, "module references BountySubmissionPackage")

    # ---- 事实 17：Controller 委托 RuntimeBoundary ----
    def test_17_controller_delegates(self) -> None:
        controller = CanaryController(
            runtime_boundary=CanaryRuntimeBoundary(
                canary_execution_integration_adapter=CanaryExecutionIntegrationAdapter()
            )
        )
        result = controller.prepare_canary_execution_integration(_request(self._prepared_plan()))
        self.assertEqual(result.execution_status, EXECUTION_READY_STATUS)
        self.assertIsNotNone(result.execution_result_ref)

    # ---- 事实 18：Controller 未接线 → BLOCK ----
    def test_18_controller_unwired_blocks(self) -> None:
        controller = CanaryController()
        result = controller.prepare_canary_execution_integration(_request(self._prepared_plan()))
        self.assertEqual(result.execution_status, EXECUTION_BLOCKED)
        import axiom.brain.canary_execution_integration as m
        forbidden = {"requests", "httpx", "socket", "urllib", "submit_bounty"}
        self.assertTrue(forbidden.isdisjoint(set(vars(m).keys())),
                        f"module bounty leaked: {forbidden & set(vars(m).keys())}")
        code_only = _strip_docstrings(inspect.getsource(m))
        self.assertNotIn("submit_bounty(", code_only, "module calls external bounty submission")
        self.assertNotIn("BountySubmissionPackage", code_only, "module references BountySubmissionPackage")


if __name__ == "__main__":
    unittest.main()
