# -*- coding: utf-8 -*-
"""
Execution Outcome Boundary 契约（AT96-105）。

在 ControlledRuntimeExecutor 与 EvidenceFinalizer 之间建立执行结果边界。
建立 RuntimeExecutionRecord -> ExecutionOutcomeBuilder -> ExecutionOutcomeRecord。

严格限制：
  - 不实现真实 Runner / 不调用 run_targeted_audit / 不触网 / 不读取
    configs/local/authorized_canary.json / 不修改 PromotionGate / IndependentVerifier /
    reporting/models.py / 已有 evidence primitive。

依赖方向（单向，禁止 Controller 直接 import outcome）：
    Controller -> RuntimeBoundary -> ExecutionOutcomeBuilder

事实 1（正常 EXECUTION_READY -> OUTCOME_READY）：builder.build(ready record) ->
    ExecutionOutcomeRecord(status="OUTCOME_READY")。
事实 2（缺 runtime record -> BLOCK）：builder.build(None) -> BLOCK。
事实 3（非法 lifecycle status != EXECUTION_READY -> BLOCK）：builder.build(CREATED record) -> BLOCK。
事实 4（execution_id 缺失 -> BLOCK）：builder.build(无 execution_id record) -> BLOCK。
事实 5（frozen immutable）：ExecutionOutcomeRecord 为 frozen dataclass，赋值抛 AttributeError。
事实 6（不修改 RuntimeExecutionRecord）：build 后 runtime record 的 status 仍 EXECUTION_READY。
事实 7（controller 不 import outcome）：Controller 不 import canary_execution_outcome 模块。
事实 8（runtime boundary 单向依赖）：RuntimeBoundary import outcome；Controller 不 import。
事实 9（无 network imports）：outcome 模块命名空间干净（无 requests/httpx/socket/urllib）。
事实 10（无 runner 调用）：outcome 模块不 import run_targeted_audit；不调用 execute/run/launch。
事实 11（不修改 evidence）：outcome 模块不 import evidence binding/finalizer。
事实 12（不生成 finding）：outcome 模块不 import findings models。

禁止：实现真实 Runner / execute()/run()/launch() / requests/httpx / 目标访问 / 创建 Finding /
调用 EvidenceFinalizer / 读取 configs/local / 修改 evidence / 自动提交 bounty / 修改 reporting /
PromotionGate / IndependentVerifier / findings/models.py / audit/*。

RED 证明（实现前运行）：
    ModuleNotFoundError: No module named 'axiom.brain.canary_execution_outcome'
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

from axiom.brain.canary_execution_outcome import (  # noqa: E402
    OUTCOME_READY,
    ExecutionOutcomeBuilder,
    ExecutionOutcomeRecord,
)
from axiom.brain.canary_runtime_executor import (  # noqa: E402
    CREATED,
    EXECUTION_READY,
    RuntimeExecutionRecord,
)
from axiom.brain.canary_runtime_boundary import CanaryRuntimeBoundary  # noqa: E402
from axiom.brain.canary_controller import CanaryController  # noqa: E402


# ---------------------------------------------------------------------------
# Fixtures（占位引用，非真实对象）
# ---------------------------------------------------------------------------
@dataclass(frozen=True)
class _ResultRef:
    """占位执行结果引用（仅承载 execution_contract_ref = target_scope）。"""

    execution_contract_ref: str = "ikuai8.com"


def _ready_record(**kw) -> RuntimeExecutionRecord:
    base = dict(
        execution_id="runtime-123",
        status=EXECUTION_READY,
        started_at="2026-01-01T00:00:00Z",
        result_ref=_ResultRef(),
    )
    base.update(kw)
    return RuntimeExecutionRecord(**base)


class ExecutionOutcomeContractTests(unittest.TestCase):
    """Execution Outcome Boundary 契约。"""

    def setUp(self) -> None:
        self.builder = ExecutionOutcomeBuilder()

    # ---- 事实 1：正常 EXECUTION_READY -> OUTCOME_READY ----
    def test_01_ready_allows(self) -> None:
        record = self.builder.build(_ready_record())
        self.assertEqual(record.status, OUTCOME_READY)
        self.assertEqual(record.target_scope, "ikuai8.com")
        self.assertEqual(record.execution_id, "runtime-123")

    # ---- 事实 2：缺 runtime record -> BLOCK ----
    def test_02_missing_record_blocks(self) -> None:
        record = self.builder.build(None)
        self.assertEqual(record.status, "BLOCK")

    # ---- 事实 3：非法 lifecycle status != EXECUTION_READY -> BLOCK ----
    def test_03_not_ready_blocks(self) -> None:
        record = self.builder.build(_ready_record(status=CREATED))
        self.assertEqual(record.status, "BLOCK")

    # ---- 事实 4：execution_id 缺失 -> BLOCK ----
    def test_04_missing_execution_id_blocks(self) -> None:
        record = self.builder.build(_ready_record(execution_id=""))
        self.assertEqual(record.status, "BLOCK")

    # ---- 事实 5：frozen immutable ----
    def test_05_record_immutable(self) -> None:
        record = self.builder.build(_ready_record())
        with self.assertRaises(AttributeError):
            record.status = "BLOCK"  # type: ignore[misc]

    # ---- 事实 6：不修改 RuntimeExecutionRecord ----
    def test_06_runtime_record_unchanged(self) -> None:
        runtime = _ready_record()
        before_status = runtime.status
        self.builder.build(runtime)
        self.assertEqual(runtime.status, before_status)
        self.assertEqual(runtime.status, EXECUTION_READY)

    # ---- 事实 7：controller 不 import outcome ----
    def test_07_controller_no_outcome_import(self) -> None:
        import axiom.brain.canary_controller as c
        leaked = {"canary_execution_outcome", "ExecutionOutcomeBuilder", "ExecutionOutcomeRecord"}
        self.assertTrue(leaked.isdisjoint(set(vars(c).keys())),
                        f"controller has outcome import: {leaked & set(vars(c).keys())}")

    def test_08_controller_delegates(self) -> None:
        controller = CanaryController()
        controller._runtime_boundary = CanaryRuntimeBoundary(
            execution_outcome_builder=ExecutionOutcomeBuilder(),
        )
        record = controller.prepare_execution_outcome(_ready_record())
        self.assertEqual(record.status, OUTCOME_READY)

    # ---- 事实 8：runtime boundary 单向依赖 ----
    def test_09_runtime_boundary_one_way_dependency(self) -> None:
        import axiom.brain.canary_runtime_boundary as rb
        import axiom.brain.canary_controller as c
        self.assertIn("ExecutionOutcomeBuilder", set(vars(rb).keys()),
                      "runtime boundary must import the outcome builder (one-way)")
        self.assertNotIn("canary_execution_outcome", set(vars(c).keys()),
                      "controller must NOT import the outcome module")

    def test_10_runtime_boundary_delegates(self) -> None:
        boundary = CanaryRuntimeBoundary(execution_outcome_builder=ExecutionOutcomeBuilder())
        record = boundary.prepare_execution_outcome(_ready_record())
        self.assertEqual(record.status, OUTCOME_READY)

    def test_11_runtime_boundary_no_builder_blocks(self) -> None:
        boundary = CanaryRuntimeBoundary()
        record = boundary.prepare_execution_outcome(_ready_record())
        self.assertEqual(record.status, "BLOCK")

    # ---- 事实 9：无 network imports ----
    def test_12_no_network_imports(self) -> None:
        import axiom.brain.canary_execution_outcome as m
        forbidden = {"requests", "httpx", "socket", "urllib"}
        self.assertTrue(forbidden.isdisjoint(set(vars(m).keys())),
                        f"outcome network leaked: {forbidden & set(vars(m).keys())}")

    # ---- 事实 10：无 runner 调用 ----
    def test_13_no_runner_calls(self) -> None:
        import axiom.brain.canary_execution_outcome as m
        self.assertNotIn("run_targeted_audit", set(vars(m).keys()),
                         "outcome imports the Execution Runner")
        import inspect
        source = inspect.getsource(m)
        code_only = "\n".join(source.split('"""')[2:])
        for call in ("execute(", "launch(", ".run("):
            self.assertNotIn(call, code_only, f"outcome calls {call}")

    # ---- 事实 11：不修改 evidence ----
    def test_14_no_evidence_modification(self) -> None:
        import axiom.brain.canary_execution_outcome as m
        leaked = {"canary_evidence_binding", "canary_evidence_finalizer",
                  "canary_evidence_binding_store", "EvidenceBinding", "EvidenceFinalizer"}
        self.assertTrue(leaked.isdisjoint(set(vars(m).keys())),
                        f"outcome touches evidence: {leaked & set(vars(m).keys())}")

    # ---- 事实 12：不生成 finding ----
    def test_15_no_finding_generation(self) -> None:
        import axiom.brain.canary_execution_outcome as m
        leaked = {"canary_finding", "Finding", "findings"}
        self.assertTrue(leaked.isdisjoint(set(vars(m).keys())),
                        f"outcome generates findings: {leaked & set(vars(m).keys())}")


if __name__ == "__main__":
    unittest.main()
