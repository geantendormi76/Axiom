# -*- coding: utf-8 -*-
"""
Canary Runtime Execution Receipt Integration 契约（Phase 11-I = Canary Runtime Execution Receipt Integration Contract）。

复用已有 CanaryRuntimeExecutionReceiptBoundary（Phase 11-I）：
CanaryRuntimeExecutionResult -> CanaryRuntimeExecutionReceiptRequest -> CanaryRuntimeExecutionReceipt。

本阶段定位：Receipt 凭证契约（仅生成 CanaryRuntimeExecutionReceipt，不进入真实运行时执行）。
本阶段不是：Real Canary Runtime Execution。

原则：
  - 复用已有 CanaryRuntimeExecutionReceiptBoundary（不新建 receipt 引擎 / 新建 receipt 生成器 / 不新建 approval 机制）。
  - 不复制 Phase 11-I CanaryRuntimeExecutionReceiptBoundary 的 Fail-Closed 判定；
    通过 duck typing 复用 CanaryRuntimeExecutionReceiptBoundary.evaluate（不新建 receipt 引擎）。
  - 不重新授权：Runtime Execution Contract 已在上游完成（Phase 11-H）；本阶段不重新授权、
    不新增 authorization 字段、不复制 scope/identity 校验。

目标链：
  CanaryRuntimeExecutionResult -> CanaryRuntimeExecutionReceiptRequest -> CanaryRuntimeExecutionReceipt。

禁止：新建 receipt 引擎 / 新建 receipt 生成器 / 新建 approval 机制 / 绕过
CanaryRuntimeExecutionReceiptBoundary / 进入 Bounty Submission / PromotionGate.promote() /
IndependentVerifier.verify() / BountySubmissionPackage / live target / Real Canary Execution。

禁止：requests/httpx/socket/urllib / filesystem / Finding() / FindingStore / submit_bounty /
PromotionGate / IndependentVerifier / authorized_canary.json。

依赖方向（单向，禁止 Controller 直接 import canary_runtime_execution_receipt_integration）：
    Controller -> RuntimeBoundary -> CanaryRuntimeExecutionReceiptIntegrationAdapter -> CanaryRuntimeExecutionReceiptBoundary

事实 1（valid runtime execution result -> RUNTIME_EXECUTION_RECEIPT_READY）：
    adapter.create_receipt(request with valid result) -> RUNTIME_EXECUTION_RECEIPT_READY。
事实 2（request missing -> BLOCK）：adapter.create_receipt(None) -> BLOCK。
事实 3（runtime execution result missing -> BLOCK）：adapter.create_receipt(request with result=None) -> BLOCK。
事实 4（runtime execution status invalid -> BLOCK）：adapter.create_receipt(request with non-READY result) -> BLOCK。
事实 5（receipt capability unavailable -> BLOCK）：adapter 未配 CanaryRuntimeExecutionReceiptBoundary -> BLOCK。
事实 6（frozen immutable）：CanaryRuntimeExecutionReceiptResult 为 frozen dataclass，赋值抛 AttributeError。
事实 7（Controller 不直接 import canary_runtime_execution_receipt_integration）：Controller 不 import 本模块。
事实 8（RuntimeBoundary 单向依赖）：RuntimeBoundary import 本模块；Controller 不 import。
事实 9（RuntimeBoundary 委托）：RuntimeBoundary.prepare_canary_runtime_execution_receipt_integration 委托 create_receipt。
事实 10（RuntimeBoundary 未接线 -> BLOCK）：RuntimeBoundary 未配 adapter -> BLOCK。
事实 11（Controller 委托）：Controller.prepare_canary_runtime_execution_receipt_integration 委托 RuntimeBoundary。
事实 12（无 receipt 引擎）：本模块唯一 .evaluate( 调用是向边界的委托（duck typing）；不新建 receipt 引擎。
事实 13（无 network）：本模块不 import requests/httpx/socket/urllib。
事实 14（无 filesystem）：本模块不 import os/json/Path；源码无 open(。
事实 15（不创建 Finding）：本模块不 import findings；源码无 Finding(。
事实 16（不访问 FindingStore）：本模块不引用 FindingStore。
事实 17（不提交 bounty）：本模块不引用 submit_bounty / BountySubmissionPackage。

RED 证明（实现前运行）：
    ModuleNotFoundError: No module named 'axiom.brain.canary_runtime_execution_receipt_integration'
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


from axiom.brain.canary_runtime_execution_receipt_integration import (  # noqa: E402
    RUNTIME_EXECUTION_RECEIPT_READY_STATUS,
    RUNTIME_EXECUTION_RECEIPT_BLOCKED,
    CanaryRuntimeExecutionReceiptIntegrationAdapter,
    CanaryRuntimeExecutionReceiptRequest,
    CanaryRuntimeExecutionReceiptResult,
)
from axiom.brain.canary_runtime_execution import (  # noqa: E402
    CanaryRuntimeExecutionResult,
)
from axiom.brain.canary_runtime_boundary import CanaryRuntimeBoundary  # noqa: E402
from axiom.brain.canary_controller import CanaryController  # noqa: E402


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------
def _runtime_execution_result(execution_status: str = "RUNTIME_EXECUTION_READY") -> Any:
    return CanaryRuntimeExecutionResult(
        execution_status=execution_status,
        target_identity="https://example.com",
        scope="https://example.com/*",
        runtime_reference="runtime-ref-0001",
        reason="canary runtime execution result prepared",
    )


def _request(runtime_execution_result: Any) -> Any:
    return CanaryRuntimeExecutionReceiptRequest(
        runtime_execution_result=runtime_execution_result,
    )


class CanaryRuntimeExecutionReceiptIntegrationAdapterContractTests(unittest.TestCase):
    """Canary Runtime Execution Receipt Integration 契约。"""

    # ---- 事实 1：valid runtime execution result -> RUNTIME_EXECUTION_RECEIPT_READY ----
    def test_01_valid_allows_ready(self) -> None:
        adapter = CanaryRuntimeExecutionReceiptIntegrationAdapter()
        result = adapter.create_receipt(_request(_runtime_execution_result()))
        self.assertEqual(result.receipt_status, RUNTIME_EXECUTION_RECEIPT_READY_STATUS)
        self.assertIsNotNone(result.runtime_execution_receipt)

    # ---- 事实 2：request missing -> BLOCK ----
    def test_02_missing_request_blocks(self) -> None:
        adapter = CanaryRuntimeExecutionReceiptIntegrationAdapter()
        result = adapter.create_receipt(None)
        self.assertEqual(result.receipt_status, RUNTIME_EXECUTION_RECEIPT_BLOCKED)

    # ---- 事实 3：runtime execution result missing -> BLOCK ----
    def test_03_missing_execution_result_blocks(self) -> None:
        adapter = CanaryRuntimeExecutionReceiptIntegrationAdapter()
        result = adapter.create_receipt(_request(runtime_execution_result=None))
        self.assertEqual(result.receipt_status, RUNTIME_EXECUTION_RECEIPT_BLOCKED)

    # ---- 事实 4：runtime execution status invalid -> BLOCK ----
    def test_04_invalid_result_blocks(self) -> None:
        adapter = CanaryRuntimeExecutionReceiptIntegrationAdapter()
        result = adapter.create_receipt(_request(_runtime_execution_result(execution_status="BLOCK")))
        self.assertEqual(result.receipt_status, RUNTIME_EXECUTION_RECEIPT_BLOCKED)

    # ---- 事实 5：receipt capability unavailable -> BLOCK ----
    def test_05_capability_unavailable_blocks(self) -> None:
        adapter = CanaryRuntimeExecutionReceiptIntegrationAdapter(
            canary_runtime_execution_receipt_boundary=None
        )
        result = adapter.create_receipt(_request(_runtime_execution_result()))
        self.assertEqual(result.receipt_status, RUNTIME_EXECUTION_RECEIPT_BLOCKED)

    # ---- 事实 6：frozen immutable ----
    def test_06_frozen_immutable(self) -> None:
        adapter = CanaryRuntimeExecutionReceiptIntegrationAdapter()
        result = adapter.create_receipt(_request(_runtime_execution_result()))
        with self.assertRaises(AttributeError):
            result.receipt_status = "BLOCK"  # type: ignore[misc]

    # ---- 事实 7：Controller 不直接 import canary_runtime_execution_receipt_integration ----
    def test_07_controller_no_direct_import(self) -> None:
        import axiom.brain.canary_controller as c
        leaked = {"canary_runtime_execution_receipt_integration",
                  "CanaryRuntimeExecutionReceiptIntegrationAdapter",
                  "CanaryRuntimeExecutionReceiptResult"}
        self.assertTrue(leaked.isdisjoint(set(vars(c).keys())),
                        f"controller has canary_runtime_execution_receipt_integration import: "
                        f"{leaked & set(vars(c).keys())}")

    # ---- 事实 8：RuntimeBoundary 单向依赖 ----
    def test_08_runtime_boundary_one_way_dependency(self) -> None:
        import axiom.brain.canary_runtime_boundary as rb
        import axiom.brain.canary_controller as c
        self.assertIn("CanaryRuntimeExecutionReceiptIntegrationAdapter", set(vars(rb).keys()),
                      "runtime boundary must import canary_runtime_execution_receipt_integration (one-way)")
        self.assertNotIn("canary_runtime_execution_receipt_integration", set(vars(c).keys()),
                      "controller must NOT import canary_runtime_execution_receipt_integration")

    # ---- 事实 9：RuntimeBoundary 委托 ----
    def test_09_runtime_boundary_delegates(self) -> None:
        boundary = CanaryRuntimeBoundary(
            canary_runtime_execution_receipt_integration_adapter=CanaryRuntimeExecutionReceiptIntegrationAdapter()
        )
        result = boundary.prepare_canary_runtime_execution_receipt_integration(_request(_runtime_execution_result()))
        self.assertEqual(result.receipt_status, RUNTIME_EXECUTION_RECEIPT_READY_STATUS)

    # ---- 事实 10：RuntimeBoundary 未接线 -> BLOCK ----
    def test_10_runtime_boundary_unwired_blocks(self) -> None:
        boundary = CanaryRuntimeBoundary()
        result = boundary.prepare_canary_runtime_execution_receipt_integration(_request(_runtime_execution_result()))
        self.assertEqual(result.receipt_status, RUNTIME_EXECUTION_RECEIPT_BLOCKED)

    # ---- 事实 11：Controller 委托 ----
    def test_11_controller_delegates(self) -> None:
        controller = CanaryController(
            runtime_boundary=CanaryRuntimeBoundary(
                canary_runtime_execution_receipt_integration_adapter=CanaryRuntimeExecutionReceiptIntegrationAdapter()
            )
        )
        result = controller.prepare_canary_runtime_execution_receipt_integration(_request(_runtime_execution_result()))
        self.assertEqual(result.receipt_status, RUNTIME_EXECUTION_RECEIPT_READY_STATUS)

    # ---- 事实 12：无 receipt 引擎 ----
    def test_12_no_receipt_engine(self) -> None:
        import axiom.brain.canary_runtime_execution_receipt_integration as m
        code_only = _strip_docstrings(inspect.getsource(m))
        # 唯一 .evaluate( 调用必须是向边界 adapter 的委托（duck typing 复用）；
        # 不得调用任何外部 receipt 引擎。
        evaluate_calls = re.findall(r"\w+\.evaluate\(", code_only)
        self.assertEqual(
            evaluate_calls,
            ["_canary_runtime_execution_receipt_boundary.evaluate("],
            "module calls an external receipt engine",
        )
        self.assertNotIn("runner", set(vars(m).keys()), "module imports receipt runner")
        self.assertNotIn("scheduler", set(vars(m).keys()), "module imports receipt scheduler")

    # ---- 事实 13：无 network ----
    def test_13_no_network(self) -> None:
        import axiom.brain.canary_runtime_execution_receipt_integration as m
        forbidden = {"requests", "httpx", "socket", "urllib"}
        self.assertTrue(forbidden.isdisjoint(set(vars(m).keys())),
                        f"module network leaked: {forbidden & set(vars(m).keys())}")

    # ---- 事实 14：无 filesystem ----
    def test_14_no_filesystem(self) -> None:
        import axiom.brain.canary_runtime_execution_receipt_integration as m
        for mod in ("os", "json", "Path"):
            self.assertNotIn(mod, set(vars(m).keys()), f"module imports {mod} (filesystem)")
        code_only = _strip_docstrings(inspect.getsource(m))
        self.assertNotIn("open(", code_only, "module reads a file")
        self.assertNotIn("authorized_canary.json", code_only,
                         "module references configs/local/authorized_canary.json in code")

    # ---- 事实 15：不创建 Finding ----
    def test_15_no_finding(self) -> None:
        import axiom.brain.canary_runtime_execution_receipt_integration as m
        self.assertNotIn("findings", set(vars(m).keys()), "module imports findings")
        code_only = _strip_docstrings(inspect.getsource(m))
        self.assertNotIn("Finding(", code_only, "module creates Finding() directly")
        self.assertNotIn("FindingStore", code_only, "module references FindingStore")

    # ---- 事实 16：不访问 FindingStore ----
    def test_16_no_finding_store(self) -> None:
        import axiom.brain.canary_runtime_execution_receipt_integration as m
        code_only = _strip_docstrings(inspect.getsource(m))
        self.assertNotIn("FindingStore", code_only, "module accesses FindingStore")
        self.assertNotIn("Finding(", code_only, "module creates Finding() directly")

    # ---- 事实 17：不提交 bounty ----
    def test_17_no_bounty(self) -> None:
        import axiom.brain.canary_runtime_execution_receipt_integration as m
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
