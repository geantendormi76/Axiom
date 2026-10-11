# -*- coding: utf-8 -*-
"""
Execution Runner Adapter Boundary 契约（Phase 7, AT76-85）。

对齐 Phase 7 AT76-85：ExecutionRunnerAdapter + ExecutionResultRef（只实现 Runner Adapter Contract；
不实现真实 Runner；建立 ControlledExecutionDecision -> ExecutionRunnerAdapter -> ExecutionResultRef）。

依赖方向（单向，禁止 Controller 直接 import Runner）：
    Controller -> RuntimeBoundary -> ExecutionRunnerAdapter

事实 A（adapter 缺失 -> BLOCK）：RuntimeBoundary 未配 adapter 时，prepare_execution_result -> BLOCK。
事实 B（adapter 存在 -> CONTRACT_READY）：adapter 已配且 decision ALLOW 时，prepare_execution_result ->
    CONTRACT_READY。
事实 C（execution result immutable）：ExecutionResultRef 为 frozen dataclass，赋值抛 AttributeError。
事实 D（controller 无 runner 依赖）：Controller 不 import canary_execution_runner_adapter 模块。
事实 E（runtime boundary 单向依赖）：RuntimeBoundary import adapter；Controller 不 import。
事实 F（无 network/filesystem leakage）：adapter 模块命名空间干净（无 requests/httpx/socket/urllib/
    os/json/Path；无 run_targeted_audit）。

补充：
  事实 G（decision != ALLOW -> BLOCK）：adapter.prepare(BLOCK decision) -> BLOCK。
  事实 H（缺 execution decision -> BLOCK）：adapter.prepare(None) -> BLOCK。
  事实 I（controller 委托）：Controller.prepare_execution_result 委托 RuntimeBoundary -> CONTRACT_READY。

禁止：实现真实 Runner / run()/execute() / requests/httpx / target access / 修改 evidence /
提交 bounty / 读取 configs/local/authorized_canary.json / 修改 reporting / PromotionGate /
IndependentVerifier / findings/models.py / audit/* / execution adapter。

RED 证明（实现前运行）：
    ModuleNotFoundError: No module named 'axiom.brain.canary_execution_runner_adapter'
"""

import os
import sys
import unittest
from dataclasses import dataclass

_CORE_SRC = os.path.join(
    os.path.dirname(os.path.abspath(__file__)), "..", "..", "packages", "core", "src",
)
if _CORE_SRC not in sys.path:
    sys.path.insert(0, _CORE_SRC)

from axiom.brain.canary_execution_runner_adapter import (  # noqa: E402
    ExecutionResultRef,
    ExecutionRunnerAdapter,
)
from axiom.brain.canary_runtime_boundary import CanaryRuntimeBoundary  # noqa: E402
from axiom.brain.canary_controller import CanaryController  # noqa: E402


# ---------------------------------------------------------------------------
# Fixtures（占位引用，非真实对象）
# ---------------------------------------------------------------------------
@dataclass(frozen=True)
class _ExecutionDecision:
    """占位 execution decision（仅承载 status / authorization_ref / target_scope）。"""

    status: str = "ALLOW"
    authorization_ref: str = "auth-123"
    target_scope: str = "ikuai8.com"


def _request(**kw) -> _ExecutionDecision:
    base = dict(status="ALLOW", authorization_ref="auth-123", target_scope="ikuai8.com")
    base.update(kw)
    return _ExecutionDecision(**base)


class ExecutionRunnerAdapterContractTests(unittest.TestCase):
    """Execution Runner Adapter Boundary 契约。"""

    def setUp(self) -> None:
        self.adapter = ExecutionRunnerAdapter()

    # ---- 事实 B：adapter 存在 -> CONTRACT_READY ----
    def test_01_adapter_present_allows(self) -> None:
        result = self.adapter.prepare(_request())
        self.assertEqual(result.status, "CONTRACT_READY")
        self.assertEqual(result.execution_contract_ref, "ikuai8.com")
        self.assertEqual(result.execution_policy_ref, "auth-123")

    # ---- 事实 G：decision != ALLOW -> BLOCK ----
    def test_02_decision_not_allowed_blocks(self) -> None:
        result = self.adapter.prepare(_request(status="BLOCK"))
        self.assertEqual(result.status, "BLOCK")

    # ---- 事实 H：缺 execution decision -> BLOCK ----
    def test_03_missing_decision_blocks(self) -> None:
        result = self.adapter.prepare(None)
        self.assertEqual(result.status, "BLOCK")

    # ---- 事实 A：adapter 缺失 -> BLOCK ----
    def test_04_adapter_missing_blocks(self) -> None:
        boundary = CanaryRuntimeBoundary()
        result = boundary.prepare_execution_result(_request())
        self.assertEqual(result.status, "BLOCK")

    def test_05_adapter_wired_allows(self) -> None:
        boundary = CanaryRuntimeBoundary(execution_runner_adapter=ExecutionRunnerAdapter())
        result = boundary.prepare_execution_result(_request())
        self.assertEqual(result.status, "CONTRACT_READY")

    # ---- 事实 C：execution result immutable ----
    def test_06_result_immutable(self) -> None:
        result = self.adapter.prepare(_request())
        with self.assertRaises(AttributeError):
            result.status = "BLOCK"  # type: ignore[misc]

    # ---- 事实 D：controller 无 runner 依赖 ----
    def test_07_controller_no_runner_dependency(self) -> None:
        import axiom.brain.canary_controller as c
        leaked = {"canary_execution_runner_adapter", "ExecutionRunnerAdapter", "ExecutionResultRef"}
        self.assertTrue(leaked.isdisjoint(set(vars(c).keys())),
                        f"controller has runner dependency: {leaked & set(vars(c).keys())}")

    def test_08_controller_delegates(self) -> None:
        controller = CanaryController()
        controller._runtime_boundary = CanaryRuntimeBoundary(
            execution_runner_adapter=ExecutionRunnerAdapter(),
        )
        result = controller.prepare_execution_result(_request())
        self.assertEqual(result.status, "CONTRACT_READY")

    # ---- 事实 E：runtime boundary 单向依赖 ----
    def test_09_runtime_boundary_one_way_dependency(self) -> None:
        import axiom.brain.canary_runtime_boundary as rb
        import axiom.brain.canary_controller as c
        self.assertIn("ExecutionRunnerAdapter", set(vars(rb).keys()),
                      "runtime boundary must import the runner adapter (one-way)")
        self.assertNotIn("canary_execution_runner_adapter", set(vars(c).keys()),
                      "controller must NOT import the runner adapter")

    # ---- 事实 F：无 network/filesystem leakage ----
    def test_10_no_network_filesystem_leakage(self) -> None:
        import axiom.brain.canary_execution_runner_adapter as m
        forbidden = {"requests", "httpx", "socket", "urllib", "os", "json", "Path", "run_targeted_audit"}
        leaked = forbidden & set(vars(m).keys())
        self.assertTrue(not leaked, f"runner adapter leaked: {leaked}")
        import inspect
        source = inspect.getsource(m)
        code_only = "\n".join(source.split('"""')[2:])
        self.assertNotIn("open(", code_only, "runner adapter opens a file")
        self.assertNotIn("execute(", code_only, "runner adapter calls execute")
        self.assertNotIn("run(", code_only, "runner adapter calls run")
        self.assertNotIn("authorized_canary.json", code_only,
                         "runner adapter references configs/local/authorized_canary.json in code")

    def test_11_no_evidence_modification(self) -> None:
        import axiom.brain.canary_execution_runner_adapter as m
        leaked = {"canary_evidence_binding", "canary_evidence_finalizer",
                  "canary_evidence_binding_store", "EvidenceBinding", "EvidenceFinalizer"}
        self.assertTrue(leaked.isdisjoint(set(vars(m).keys())),
                        f"runner adapter touches evidence: {leaked & set(vars(m).keys())}")


if __name__ == "__main__":
    unittest.main()
