# -*- coding: utf-8 -*-
"""
Canary Runtime Execution Integration 契约（Phase 11-H = Canary Runtime Execution Integration Contract）。

复用已有 CanaryRuntimeExecutionAdapter（Phase 9-E）：
CanaryExecutionResult -> CanaryRuntimeExecutionRequest -> CanaryRuntimeExecutionResult。

本阶段定位：Runtime Execution Contract（仅生成 CanaryRuntimeExecutionResult，不进入真实运行时执行）。
本阶段不是：Real Canary Runtime Execution。

原则：
  - 复用已有 CanaryRuntimeExecutionAdapter（不新建 runtime runner / 不新建 scheduler /
    不新建 network layer）。
  - 不复制 Phase 9-E CanaryRuntimeExecutionAdapter 的 Fail-Closed 判定；
    通过 duck typing 复用 CanaryRuntimeExecutionAdapter.execute（不新建 runner/scheduler/network）。
  - 不重新授权：Execution Contract 已在上游完成（Phase 11-G）；本阶段不重新授权、
    不新增 authorization 字段、不复制 scope/identity 校验。

目标链：
  CanaryExecutionResult -> CanaryRuntimeExecutionRequest -> CanaryRuntimeExecutionResult。

禁止：新建 runtime runner / 新建 runner / 新建 scheduler / 新建 network layer / 绕过
CanaryRuntimeExecutionAdapter / 进入真实运行时执行 / browser execution / real payload execution /
PromotionGate.promote() / IndependentVerifier.verify() / BountySubmissionPackage / live target。

禁止：requests/httpx/socket/urllib / filesystem / Finding() / FindingStore / submit_bounty /
PromotionGate / IndependentVerifier / authorized_canary.json。

依赖方向（单向，禁止 Controller 直接 import canary_runtime_execution_integration）：
    Controller -> RuntimeBoundary -> CanaryRuntimeExecutionIntegrationAdapter -> CanaryRuntimeExecutionAdapter

事实 1（valid execution result + runtime_mode -> RUNTIME_EXECUTION_READY）：
    adapter.execute(request with valid result) -> RUNTIME_EXECUTION_READY。
事实 2（request missing -> BLOCK）：adapter.execute(None) -> BLOCK。
事实 3（execution result missing -> BLOCK）：adapter.execute(request with execution_result=None) -> BLOCK。
事实 4（execution result status invalid -> BLOCK）：adapter.execute(request with non-READY result) -> BLOCK。
事实 5（runtime execution adapter unavailable -> BLOCK）：adapter 未配 CanaryRuntimeExecutionAdapter -> BLOCK。
事实 6（frozen immutable）：CanaryRuntimeExecutionResult 为 frozen dataclass，赋值抛 AttributeError。
事实 7（Controller 不直接 import canary_runtime_execution_integration）：Controller 不 import 本模块。
事实 8（RuntimeBoundary 单向依赖）：RuntimeBoundary import 本模块；Controller 不 import。
事实 9（RuntimeBoundary 委托）：RuntimeBoundary.prepare_canary_runtime_execution_integration 委托 execute。
事实 10（RuntimeBoundary 未接线 -> BLOCK）：RuntimeBoundary 未配 adapter -> BLOCK。
事实 11（Controller 委托）：Controller.prepare_canary_runtime_execution_integration 委托 RuntimeBoundary。
事实 12（无 runtime execution）：本模块不 import runtime runner / scheduler；源码无 .execute( 调用 runner。
事实 13（无 network）：本模块不 import requests/httpx/socket/urllib。
事实 14（无 filesystem）：本模块不 import os/json/Path；源码无 open(。
事实 15（不创建 Finding）：本模块不 import findings；源码无 Finding(。
事实 16（不访问 FindingStore）：本模块不引用 FindingStore。
事实 17（不提交 bounty）：本模块不引用 submit_bounty / BountySubmissionPackage。

RED 证明（实现前运行）：
    ModuleNotFoundError: No module named 'axiom.brain.canary_runtime_execution_integration'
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


from axiom.brain.canary_runtime_execution_integration import (  # noqa: E402
    RUNTIME_EXECUTION_READY_STATUS,
    RUNTIME_EXECUTION_BLOCKED,
    CanaryRuntimeExecutionIntegrationAdapter,
    CanaryRuntimeExecutionResult,
)
from axiom.brain.canary_runtime_execution import (  # noqa: E402
    CanaryRuntimeExecutionRequest,
)
from axiom.brain.canary_execution import (  # noqa: E402
    CanaryExecutionResult,
)
from axiom.brain.canary_runtime_boundary import CanaryRuntimeBoundary  # noqa: E402
from axiom.brain.canary_controller import CanaryController  # noqa: E402


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------
def _execution_result(execution_status: str = "EXECUTION_READY") -> Any:
    return CanaryExecutionResult(
        execution_status=execution_status,
        target_identity="https://example.com",
        scope="https://example.com/*",
        evidence_reference="evidence-canary-0001",
        reason="canary execution result prepared",
    )


def _request(execution_result: Any, runtime_mode: str = "canary") -> Any:
    return CanaryRuntimeExecutionRequest(
        execution_result=execution_result,
        runtime_mode=runtime_mode,
    )


class CanaryRuntimeExecutionIntegrationAdapterContractTests(unittest.TestCase):
    """Canary Runtime Execution Integration 契约。"""

    # ---- 事实 1：valid execution result + runtime_mode -> RUNTIME_EXECUTION_READY ----
    def test_01_valid_allows_ready(self) -> None:
        adapter = CanaryRuntimeExecutionIntegrationAdapter()
        result = adapter.execute(_request(_execution_result()))
        self.assertEqual(result.execution_status, RUNTIME_EXECUTION_READY_STATUS)
        self.assertIsNotNone(result.runtime_reference)

    # ---- 事实 2：request missing -> BLOCK ----
    def test_02_missing_request_blocks(self) -> None:
        adapter = CanaryRuntimeExecutionIntegrationAdapter()
        result = adapter.execute(None)
        self.assertEqual(result.execution_status, RUNTIME_EXECUTION_BLOCKED)

    # ---- 事实 3：execution result missing -> BLOCK ----
    def test_03_missing_execution_result_blocks(self) -> None:
        adapter = CanaryRuntimeExecutionIntegrationAdapter()
        result = adapter.execute(_request(execution_result=None))
        self.assertEqual(result.execution_status, RUNTIME_EXECUTION_BLOCKED)

    # ---- 事实 4：execution result status invalid -> BLOCK ----
    def test_04_invalid_result_blocks(self) -> None:
        adapter = CanaryRuntimeExecutionIntegrationAdapter()
        result = adapter.execute(_request(_execution_result(execution_status="BLOCK")))
        self.assertEqual(result.execution_status, RUNTIME_EXECUTION_BLOCKED)

    # ---- 事实 5：runtime execution adapter unavailable -> BLOCK ----
    def test_05_adapter_unavailable_blocks(self) -> None:
        adapter = CanaryRuntimeExecutionIntegrationAdapter(
            canary_runtime_execution_adapter=None
        )
        result = adapter.execute(_request(_execution_result()))
        self.assertEqual(result.execution_status, RUNTIME_EXECUTION_BLOCKED)

    # ---- 事实 6：frozen immutable ----
    def test_06_frozen_immutable(self) -> None:
        adapter = CanaryRuntimeExecutionIntegrationAdapter()
        result = adapter.execute(_request(_execution_result()))
        with self.assertRaises(AttributeError):
            result.execution_status = "BLOCK"  # type: ignore[misc]

    # ---- 事实 7：Controller 不直接 import canary_runtime_execution_integration ----
    def test_07_controller_no_direct_import(self) -> None:
        import axiom.brain.canary_controller as c
        leaked = {"canary_runtime_execution_integration",
                  "CanaryRuntimeExecutionIntegrationAdapter",
                  "CanaryRuntimeExecutionResult"}
        self.assertTrue(leaked.isdisjoint(set(vars(c).keys())),
                        f"controller has canary_runtime_execution_integration import: "
                        f"{leaked & set(vars(c).keys())}")

    # ---- 事实 8：RuntimeBoundary 单向依赖 ----
    def test_08_runtime_boundary_one_way_dependency(self) -> None:
        import axiom.brain.canary_runtime_boundary as rb
        import axiom.brain.canary_controller as c
        self.assertIn("CanaryRuntimeExecutionIntegrationAdapter", set(vars(rb).keys()),
                      "runtime boundary must import canary_runtime_execution_integration (one-way)")
        self.assertNotIn("canary_runtime_execution_integration", set(vars(c).keys()),
                      "controller must NOT import canary_runtime_execution_integration")

    # ---- 事实 9：RuntimeBoundary 委托 ----
    def test_09_runtime_boundary_delegates(self) -> None:
        boundary = CanaryRuntimeBoundary(
            canary_runtime_execution_integration_adapter=CanaryRuntimeExecutionIntegrationAdapter()
        )
        result = boundary.prepare_canary_runtime_execution_integration(_request(_execution_result()))
        self.assertEqual(result.execution_status, RUNTIME_EXECUTION_READY_STATUS)

    # ---- 事实 10：RuntimeBoundary 未接线 -> BLOCK ----
    def test_10_runtime_boundary_unwired_blocks(self) -> None:
        boundary = CanaryRuntimeBoundary()
        result = boundary.prepare_canary_runtime_execution_integration(_request(_execution_result()))
        self.assertEqual(result.execution_status, RUNTIME_EXECUTION_BLOCKED)

    # ---- 事实 11：Controller 委托 ----
    def test_11_controller_delegates(self) -> None:
        controller = CanaryController(
            runtime_boundary=CanaryRuntimeBoundary(
                canary_runtime_execution_integration_adapter=CanaryRuntimeExecutionIntegrationAdapter()
            )
        )
        result = controller.prepare_canary_runtime_execution_integration(_request(_execution_result()))
        self.assertEqual(result.execution_status, RUNTIME_EXECUTION_READY_STATUS)

    # ---- 事实 12：无 runtime execution ----
    def test_12_no_runtime_execution(self) -> None:
        import re
        import axiom.brain.canary_runtime_execution_integration as m
        code_only = _strip_docstrings(inspect.getsource(m))
        # 唯一 .execute( 调用必须是向边界 adapter 的委托（duck typing 复用）；
        # 不得调用任何外部 runtime runner。
        execute_calls = re.findall(r"\w+\.execute\(", code_only)
        self.assertEqual(
            execute_calls,
            ["_canary_runtime_execution_adapter.execute("],
            "module calls an external runtime runner",
        )
        self.assertNotIn("runner", set(vars(m).keys()), "module imports runtime runner")
        self.assertNotIn("scheduler", set(vars(m).keys()), "module imports scheduler")

    # ---- 事实 13：无 network ----
    def test_13_no_network(self) -> None:
        import axiom.brain.canary_runtime_execution_integration as m
        forbidden = {"requests", "httpx", "socket", "urllib"}
        self.assertTrue(forbidden.isdisjoint(set(vars(m).keys())),
                        f"module network leaked: {forbidden & set(vars(m).keys())}")

    # ---- 事实 14：无 filesystem ----
    def test_14_no_filesystem(self) -> None:
        import axiom.brain.canary_runtime_execution_integration as m
        for mod in ("os", "json", "Path"):
            self.assertNotIn(mod, set(vars(m).keys()), f"module imports {mod} (filesystem)")
        code_only = _strip_docstrings(inspect.getsource(m))
        self.assertNotIn("open(", code_only, "module reads a file")
        self.assertNotIn("authorized_canary.json", code_only,
                         "module references configs/local/authorized_canary.json in code")

    # ---- 事实 15：不创建 Finding ----
    def test_15_no_finding(self) -> None:
        import axiom.brain.canary_runtime_execution_integration as m
        self.assertNotIn("findings", set(vars(m).keys()), "module imports findings")
        code_only = _strip_docstrings(inspect.getsource(m))
        self.assertNotIn("Finding(", code_only, "module creates Finding() directly")
        self.assertNotIn("FindingStore", code_only, "module references FindingStore")

    # ---- 事实 16：不访问 FindingStore ----
    def test_16_no_finding_store(self) -> None:
        import axiom.brain.canary_runtime_execution_integration as m
        code_only = _strip_docstrings(inspect.getsource(m))
        self.assertNotIn("FindingStore", code_only, "module accesses FindingStore")
        self.assertNotIn("Finding(", code_only, "module creates Finding() directly")

    # ---- 事实 17：不提交 bounty ----
    def test_17_no_bounty(self) -> None:
        import axiom.brain.canary_runtime_execution_integration as m
        forbidden = {"requests", "httpx", "socket", "urllib", "submit_bounty"}
        self.assertTrue(forbidden.isdisjoint(set(vars(m).keys())),
                        f"module bounty leaked: {forbidden & set(vars(m).keys())}"
                        )
        code_only = _strip_docstrings(inspect.getsource(m))
        self.assertNotIn("submit_bounty(", code_only, "module calls external bounty submission")
        self.assertNotIn("BountySubmissionPackage", code_only,
                         "module references BountySubmissionPackage")


if __name__ == "__main__":
    unittest.main()
