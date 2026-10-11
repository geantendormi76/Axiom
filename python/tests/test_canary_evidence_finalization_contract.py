# -*- coding: utf-8 -*-
"""
Evidence Finalization Boundary 契约（AT106-115）。

建立 ExecutionOutcome → EvidenceFinalizer 的 Evidence Finalization Boundary Contract。
建立 ExecutionOutcomeRecord → EvidenceFinalizer → EvidenceFinalizationRecord。

严格遵守 D1-D7 冻结架构：
  - 新增 canary_evidence_finalization.py
  - RuntimeBoundary 增加可选 evidence_finalizer 注入点
  - Controller 仅委托 RuntimeBoundary

禁止：Controller import evidence 模块 / 调用真实 Runner / 网络访问 / 修改已有 evidence
binding/finalizer 原语 / 创建 Finding / 修改 findings/models.py / 提交 bounty /
读取 configs/local/authorized_canary.json。

依赖方向（单向，禁止 Controller 直接 import evidence finalization）：
    Controller -> RuntimeBoundary -> EvidenceFinalizer

事实 1（缺 outcome → BLOCK）：finalizer.finalize(None) → BLOCK。
事实 2（非 OUTCOME_READY → BLOCK）：finalizer.finalize(FAILED outcome) → BLOCK。
事实 3（缺 execution_id → BLOCK）：finalizer.finalize(无 execution_id outcome) → BLOCK。
事实 4（正常 outcome → EVIDENCE_READY）：finalizer.finalize(ready outcome) → EVIDENCE_READY。
事实 5（frozen immutable）：EvidenceFinalizationRecord 为 frozen dataclass，赋值抛 AttributeError。
事实 6（不修改 ExecutionOutcomeRecord）：finalize 后 outcome 的 status 仍 OUTCOME_READY。
事实 7（controller 不 import evidence finalization）：Controller 不 import
    canary_evidence_finalization 模块。
事实 8（runtime boundary 单向依赖）：RuntimeBoundary import finalizer；Controller 不 import。
事实 9（无 network import）：finalizer 模块命名空间干净（无 requests/httpx/socket/urllib）。
事实 10（无 runner 调用）：finalizer 模块不 import run_targeted_audit；不调用 execute/run/launch。
事实 11（不生成 Finding）：finalizer 模块不 import findings models。
事实 12（不提交 bounty）：finalizer 模块不引用外部 bounty 平台（无 submit_bounty/requests）。
事实 13（无 filesystem access）：finalizer 模块不 import os/json/Path；不打开文件。
事实 14（无 evidence binding mutation）：finalizer 模块不 import evidence binding；不修改 binding。
事实 15（delegate behavior）：Controller.finalize_evidence 委托 RuntimeBoundary → EVIDENCE_READY。

禁止：实现真实 Runner / execute()/run()/launch() / requests/httpx / 目标访问 / 创建 Finding /
修改 findings/models.py / 自动提交 bounty / 读取 configs/local / 修改 evidence binding/finalizer。

RED 证明（实现前运行）：
    ModuleNotFoundError: No module named 'axiom.brain.canary_evidence_finalization'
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

from axiom.brain.canary_evidence_finalization import (  # noqa: E402
    EVIDENCE_READY,
    EvidenceFinalizationRecord,
    EvidenceFinalizationRequest,
    EvidenceFinalizer,
)
from axiom.brain.canary_execution_outcome import (  # noqa: E402
    ExecutionOutcomeRecord,
)
from axiom.brain.canary_runtime_boundary import CanaryRuntimeBoundary  # noqa: E402
from axiom.brain.canary_controller import CanaryController  # noqa: E402


# ---------------------------------------------------------------------------
# Fixtures（占位引用，非真实对象）
# ---------------------------------------------------------------------------
def _outcome(**kw) -> ExecutionOutcomeRecord:
    base = dict(
        execution_id="runtime-123",
        execution_status="EXECUTION_READY",
        target_scope="ikuai8.com",
        observations_ref="runtime-123",
        evidence_ref=None,
        created_at="2026-01-01T00:00:00Z",
        status="OUTCOME_READY",
    )
    base.update(kw)
    return ExecutionOutcomeRecord(**base)


class EvidenceFinalizationContractTests(unittest.TestCase):
    """Evidence Finalization Boundary 契约。"""

    def setUp(self) -> None:
        self.finalizer = EvidenceFinalizer()

    # ---- 事实 4：正常 outcome → EVIDENCE_READY ----
    def test_01_ready_allows(self) -> None:
        record = self.finalizer.finalize(_outcome())
        self.assertEqual(record.status, EVIDENCE_READY)
        self.assertEqual(record.execution_id, "runtime-123")
        self.assertEqual(record.evidence_anchor, "runtime-123")

    # ---- 事实 1：缺 outcome → BLOCK ----
    def test_02_missing_outcome_blocks(self) -> None:
        record = self.finalizer.finalize(None)
        self.assertEqual(record.status, "BLOCK")

    def test_03_missing_outcome_ref_blocks(self) -> None:
        request = EvidenceFinalizationRequest(execution_outcome_ref=None)
        record = self.finalizer.finalize(request)
        self.assertEqual(record.status, "BLOCK")

    # ---- 事实 2：非 OUTCOME_READY → BLOCK ----
    def test_04_not_ready_blocks(self) -> None:
        record = self.finalizer.finalize(_outcome(status="FAILED"))
        self.assertEqual(record.status, "BLOCK")

    # ---- 事实 3：缺 execution_id → BLOCK ----
    def test_05_missing_execution_id_blocks(self) -> None:
        record = self.finalizer.finalize(_outcome(execution_id=""))
        self.assertEqual(record.status, "BLOCK")

    # ---- 事实 5：frozen immutable ----
    def test_06_record_immutable(self) -> None:
        record = self.finalizer.finalize(_outcome())
        with self.assertRaises(AttributeError):
            record.status = "BLOCK"  # type: ignore[misc]

    # ---- 事实 6：不修改 ExecutionOutcomeRecord ----
    def test_07_outcome_unchanged(self) -> None:
        outcome = _outcome()
        before_status = outcome.status
        self.finalizer.finalize(outcome)
        self.assertEqual(outcome.status, before_status)
        self.assertEqual(outcome.status, "OUTCOME_READY")

    # ---- 事实 7：controller 不 import evidence finalization ----
    def test_08_controller_no_finalization_import(self) -> None:
        import axiom.brain.canary_controller as c
        leaked = {"canary_evidence_finalization", "EvidenceFinalizer",
                  "EvidenceFinalizationRecord", "EvidenceFinalizationRequest"}
        self.assertTrue(leaked.isdisjoint(set(vars(c).keys())),
                        f"controller has finalization import: {leaked & set(vars(c).keys())}")

    def test_09_controller_delegates(self) -> None:
        controller = CanaryController()
        controller._runtime_boundary = CanaryRuntimeBoundary(
            evidence_finalizer=EvidenceFinalizer(),
        )
        record = controller.finalize_evidence(_outcome())
        self.assertEqual(record.status, EVIDENCE_READY)

    # ---- 事实 8：runtime boundary 单向依赖 ----
    def test_10_runtime_boundary_one_way_dependency(self) -> None:
        import axiom.brain.canary_runtime_boundary as rb
        import axiom.brain.canary_controller as c
        self.assertIn("EvidenceFinalizer", set(vars(rb).keys()),
                      "runtime boundary must import the finalizer (one-way)")
        self.assertNotIn("canary_evidence_finalization", set(vars(c).keys()),
                      "controller must NOT import the finalization module")

    def test_11_runtime_boundary_delegates(self) -> None:
        boundary = CanaryRuntimeBoundary(evidence_finalizer=EvidenceFinalizer())
        record = boundary.finalize_evidence(_outcome())
        self.assertEqual(record.status, EVIDENCE_READY)

    def test_12_runtime_boundary_no_finalizer_blocks(self) -> None:
        boundary = CanaryRuntimeBoundary()
        record = boundary.finalize_evidence(_outcome())
        self.assertEqual(record.status, "BLOCK")

    # ---- 事实 9：无 network import ----
    def test_13_no_network_imports(self) -> None:
        import axiom.brain.canary_evidence_finalization as m
        forbidden = {"requests", "httpx", "socket", "urllib"}
        self.assertTrue(forbidden.isdisjoint(set(vars(m).keys())),
                        f"finalizer network leaked: {forbidden & set(vars(m).keys())}")

    # ---- 事实 10：无 runner 调用 ----
    def test_14_no_runner_calls(self) -> None:
        import axiom.brain.canary_evidence_finalization as m
        self.assertNotIn("run_targeted_audit", set(vars(m).keys()),
                         "finalizer imports the Execution Runner")
        import inspect
        source = inspect.getsource(m)
        code_only = "\n".join(source.split('"""')[2:])
        for call in ("execute(", "launch(", ".run("):
            self.assertNotIn(call, code_only, f"finalizer calls {call}")

    # ---- 事实 11：不生成 Finding ----
    def test_15_no_finding_generation(self) -> None:
        import axiom.brain.canary_evidence_finalization as m
        leaked = {"canary_finding", "Finding", "findings"}
        self.assertTrue(leaked.isdisjoint(set(vars(m).keys())),
                        f"finalizer generates findings: {leaked & set(vars(m).keys())}")

    # ---- 事实 12：不提交 bounty ----
    def test_16_no_bounty_submission(self) -> None:
        import axiom.brain.canary_evidence_finalization as m
        forbidden = {"requests", "httpx", "socket", "submit_bounty"}
        leaked = forbidden & set(vars(m).keys())
        self.assertTrue(not leaked, f"finalizer has bounty submission: {leaked}")
        import inspect
        source = inspect.getsource(m)
        code_only = "\n".join(source.split('"""')[2:])
        self.assertNotIn("submit_bounty(", code_only, "finalizer calls external bounty submission")

    # ---- 事实 13：无 filesystem access ----
    def test_17_no_filesystem_access(self) -> None:
        import axiom.brain.canary_evidence_finalization as m
        for mod in ("os", "json", "Path"):
            self.assertNotIn(mod, set(vars(m).keys()),
                             f"finalizer imports {mod} (filesystem access)")
        import inspect
        source = inspect.getsource(m)
        code_only = "\n".join(source.split('"""')[2:])
        self.assertNotIn("open(", code_only, "finalizer opens a file")
        self.assertNotIn("authorized_canary.json", code_only,
                         "finalizer references configs/local/authorized_canary.json in code")

    # ---- 事实 14：无 evidence binding mutation ----
    def test_18_no_evidence_binding_mutation(self) -> None:
        import axiom.brain.canary_evidence_finalization as m
        leaked = {"canary_evidence_binding", "canary_evidence_binding_store",
                  "EvidenceBinding", "EvidenceBindingStore"}
        self.assertTrue(leaked.isdisjoint(set(vars(m).keys())),
                        f"finalizer touches evidence binding: {leaked & set(vars(m).keys())}")


if __name__ == "__main__":
    unittest.main()
