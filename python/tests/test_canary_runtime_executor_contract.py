# -*- coding: utf-8 -*-
"""
Minimal Controlled Canary Runtime Skeleton 契约（Phase 7, AT86-95）。

对齐 Phase 7 AT86-95：只建立真实运行骨架，不连接真实目标。建立
RuntimeExecutionRequest -> RuntimeExecutionRecord -> ExecutionReceipt（骨架）。

禁止：真实 HTTP / DNS / 扫描 / 目标访问 / 真实 Runner / 真实 bounty API。

依赖方向（单向，禁止 Controller 直接 import executor）：
    Controller -> RuntimeBoundary -> ControlledRuntimeExecutor

事实 A（正常：AUTHORIZED -> EXECUTION_READY）：executor.prepare(完整 request) ->
    RuntimeExecutionRecord(status="EXECUTION_READY")。
事实 B（缺 authorization -> BLOCK）：request.authorization_ref=None -> BLOCK。
事实 C（缺 execution contract -> BLOCK）：request.execution_contract_ref=None -> BLOCK。
事实 D1（合法链路）：CREATED -> AUTHORIZED -> EXECUTION_READY 全通过。
事实 D2（COMPLETED -> CREATED 非法）：raise IllegalLifecycleTransitionError。
事实 D3（FAILED -> EXECUTION_READY 非法）：raise IllegalLifecycleTransitionError。
事实 E（frozen immutable）：RuntimeExecutionRecord 为 frozen dataclass，赋值抛 AttributeError。
事实 F（无 network imports）：executor 模块命名空间干净（无 requests/httpx/socket/urllib）。
事实 G（无 runner 调用）：executor 模块不 import run_targeted_audit；不调用 execute/run/launch。
事实 H（controller 无 executor import）：Controller 不 import canary_runtime_executor 模块。
事实 I（runtime boundary 单向依赖）：RuntimeBoundary import executor；Controller 不 import。
事实 J（runtime boundary 委托）：RuntimeBoundary.prepare_runtime_execution -> EXECUTION_READY。
事实 K（runtime boundary 无 executor -> BLOCK）：RuntimeBoundary 未配 executor -> BLOCK。
事实 L（controller 委托）：Controller.prepare_runtime_execution -> EXECUTION_READY。

禁止：实现真实 Runner / execute()/run()/launch() / requests/httpx / 目标访问 / 修改 evidence /
自动提交 bounty / 读取 configs/local / 创建 authorized_canary.json / 修改 reporting /
PromotionGate / IndependentVerifier / findings/models.py / audit/* / execution adapter /
execution runner adapter。

RED 证明（实现前运行）：
    ModuleNotFoundError: No module named 'axiom.brain.canary_runtime_executor'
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

from axiom.brain.canary_runtime_executor import (  # noqa: E402
    CREATED,
    AUTHORIZED,
    EXECUTION_READY,
    FAILED,
    COMPLETED,
    IllegalLifecycleTransitionError,
    RuntimeExecutionRecord,
    RuntimeExecutionRequest,
    ControlledRuntimeExecutor,
)
from axiom.brain.canary_runtime_boundary import CanaryRuntimeBoundary  # noqa: E402
from axiom.brain.canary_controller import CanaryController  # noqa: E402


# ---------------------------------------------------------------------------
# Fixtures（占位引用，非真实对象）
# ---------------------------------------------------------------------------
@dataclass(frozen=True)
class _ContractRef:
    """占位执行契约（仅承载 contract_id / target_scope / approved_methods）。"""

    contract_id: str = "contract-123"
    target_scope: str = "ikuai8.com"
    approved_methods: tuple = ("GET", "HEAD")


@dataclass(frozen=True)
class _Policy:
    """占位执行策略（仅承载 allowed_methods / target_scope / max_actions）。"""

    allowed_methods: tuple = ("GET", "HEAD")
    target_scope: str = "ikuai8.com"
    max_actions: int = 100


def _request(**kw) -> RuntimeExecutionRequest:
    base = dict(
        execution_contract_ref=_ContractRef(),
        execution_policy_ref=_Policy(),
        authorization_ref="auth-123",
        target_scope="ikuai8.com",
        approved_methods=("GET", "HEAD"),
    )
    base.update(kw)
    return RuntimeExecutionRequest(**base)


class RuntimeExecutorContractTests(unittest.TestCase):
    """Minimal Controlled Canary Runtime Skeleton 契约。"""

    def setUp(self) -> None:
        self.executor = ControlledRuntimeExecutor()

    # ---- 事实 A：正常 -> EXECUTION_READY ----
    def test_01_normal_allows(self) -> None:
        record = self.executor.prepare(_request())
        self.assertEqual(record.status, EXECUTION_READY)
        self.assertTrue(record.execution_id)

    # ---- 事实 B：缺 authorization -> BLOCK ----
    def test_02_missing_authorization_blocks(self) -> None:
        record = self.executor.prepare(_request(authorization_ref=None))
        self.assertEqual(record.status, "BLOCK")

    # ---- 事实 C：缺 execution contract -> BLOCK ----
    def test_03_missing_contract_blocks(self) -> None:
        record = self.executor.prepare(_request(execution_contract_ref=None))
        self.assertEqual(record.status, "BLOCK")

    # ---- 事实 D1：合法链路 CREATED -> AUTHORIZED -> EXECUTION_READY ----
    def test_04_valid_transition_chain(self) -> None:
        record = RuntimeExecutionRecord(execution_id="x", status=CREATED)
        record = record.transition(AUTHORIZED)
        self.assertEqual(record.status, "AUTHORIZED")
        record = record.transition(EXECUTION_READY)
        self.assertEqual(record.status, EXECUTION_READY)

    # ---- 事实 D2：COMPLETED -> CREATED 非法 ----
    def test_05_completed_to_created_illegal(self) -> None:
        record = RuntimeExecutionRecord(execution_id="x", status=COMPLETED)
        with self.assertRaises(IllegalLifecycleTransitionError):
            record.transition(CREATED)

    # ---- 事实 D3：FAILED -> EXECUTION_READY 非法 ----
    def test_06_failed_to_execution_ready_illegal(self) -> None:
        record = RuntimeExecutionRecord(execution_id="x", status=FAILED)
        with self.assertRaises(IllegalLifecycleTransitionError):
            record.transition(EXECUTION_READY)

    # ---- 事实 E：frozen immutable ----
    def test_07_record_immutable(self) -> None:
        record = self.executor.prepare(_request())
        with self.assertRaises(AttributeError):
            record.status = "FAILED"  # type: ignore[misc]

    # ---- 事实 K：runtime boundary 无 executor -> BLOCK ----
    def test_08_runtime_boundary_no_executor_blocks(self) -> None:
        boundary = CanaryRuntimeBoundary()
        record = boundary.prepare_runtime_execution(_request())
        self.assertEqual(record.status, "BLOCK")

    def test_09_runtime_boundary_delegates(self) -> None:
        boundary = CanaryRuntimeBoundary(runtime_executor=ControlledRuntimeExecutor())
        record = boundary.prepare_runtime_execution(_request())
        self.assertEqual(record.status, EXECUTION_READY)

    # ---- 事实 H：controller 无 executor import ----
    def test_10_controller_no_executor_import(self) -> None:
        import axiom.brain.canary_controller as c
        leaked = {"canary_runtime_executor", "ControlledRuntimeExecutor", "RuntimeExecutionRecord"}
        self.assertTrue(leaked.isdisjoint(set(vars(c).keys())),
                        f"controller has executor import: {leaked & set(vars(c).keys())}")

    def test_11_controller_delegates(self) -> None:
        controller = CanaryController()
        controller._runtime_boundary = CanaryRuntimeBoundary(
            runtime_executor=ControlledRuntimeExecutor(),
        )
        record = controller.prepare_runtime_execution(_request())
        self.assertEqual(record.status, EXECUTION_READY)

    # ---- 事实 I：runtime boundary 单向依赖 ----
    def test_12_runtime_boundary_one_way_dependency(self) -> None:
        import axiom.brain.canary_runtime_boundary as rb
        import axiom.brain.canary_controller as c
        self.assertIn("ControlledRuntimeExecutor", set(vars(rb).keys()),
                      "runtime boundary must import the executor (one-way)")
        self.assertNotIn("canary_runtime_executor", set(vars(c).keys()),
                      "controller must NOT import the executor module")

    # ---- 事实 F：无 network imports ----
    def test_13_no_network_imports(self) -> None:
        import axiom.brain.canary_runtime_executor as m
        forbidden = {"requests", "httpx", "socket", "urllib"}
        self.assertTrue(forbidden.isdisjoint(set(vars(m).keys())),
                        f"executor network leaked: {forbidden & set(vars(m).keys())}")

    # ---- 事实 G：无 runner 调用 ----
    def test_14_no_runner_calls(self) -> None:
        import axiom.brain.canary_runtime_executor as m
        self.assertNotIn("run_targeted_audit", set(vars(m).keys()),
                         "executor imports the Execution Runner")
        import inspect
        source = inspect.getsource(m)
        code_only = "\n".join(source.split('"""')[2:])
        for call in ("execute(", "launch(", ".run("):
            self.assertNotIn(call, code_only, f"executor calls {call}")


if __name__ == "__main__":
    unittest.main()
