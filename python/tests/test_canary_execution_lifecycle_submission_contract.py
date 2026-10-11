# -*- coding: utf-8 -*-
"""
Execution Lifecycle + Submission Boundary 契约（AT46-50）。

对齐 Phase 6 AT46-50：ExecutionLifecycleRecord + Lifecycle guard +
ExecutionReceipt → SubmissionPackageRef 绑定 + Submission Boundary Contract。

依赖方向（单向，禁止 Controller 直接调用 Runner / 直接 import lifecycle/submission 模块）：
    Controller -> RuntimeBoundary -> ExecutionLifecycleGuard / ExecutionAdapter /
                ExecutionReceiptBuilder / SubmissionBoundary

事实 1（无 adapter → BLOCK）：submit_execution(request) 返回 SubmissionPackageRef(status="BLOCK")。
事实 2（合法 → SUBMISSION_PREPARED）：配全依赖时，submit_execution 返回
    SubmissionPackageRef(status="SUBMISSION_PREPARED")。
事实 3（lifecycle create → STARTED）：lifecycle.create(request) 返回 status="LIFECYCLE_STARTED"。
事实 4（lifecycle 正向转移）：STARTED → EXECUTING → COMPLETED → SUBMITTED 全通过。
事实 5（lifecycle 回退被拒）：EXECUTING 后回退 STARTED → IllegalLifecycleTransitionError。
事实 6（lifecycle 跨步被拒）：STARTED → COMPLETED（跳过 EXECUTING）→ IllegalLifecycleTransitionError。
事实 7（lifecycle 终态不可转移）：SUBMITTED / BLOCKED 再转移 → IllegalLifecycleTransitionError。
事实 8（submission immutable）：SubmissionPackageRef 为 frozen dataclass，赋值抛 AttributeError。
事实 9（request 不被修改）：submit_execution 后 ExecutionRequest 字段不变。
事实 10（verdict 不被修改）：authorized_context.verdict 不变。
事实 11（scope 不扩大）：submission.target_scope 与 request.target_scope 精确一致。
事实 12（无 network import）：lifecycle/submission 模块命名空间干净。
事实 13（无 runner import）：lifecycle/submission 模块不 import run_targeted_audit。
事实 14（Controller 委托）：Controller.submit_execution 委托 RuntimeBoundary → SUBMISSION_PREPARED。
事实 15（Controller 无反向 import）：Controller 不直接 import lifecycle/submission 模块。

禁止：实现真实 Runner / 触网 / 授权文件 / 自动提交外部平台 / scope 扩大 / 修改 verdict。
禁止重复已有 AT25-45 测试覆盖：本文件只测「lifecycle guard 转移语义 + submission boundary 装配
（ExecutionReceipt → SubmissionPackageRef）+ runtime boundary submit_execution 注入点 +
不修改 request/verdict/scope」。

RED 证明（实现前运行）：
    ModuleNotFoundError: No module named 'axiom.brain.canary_execution_lifecycle'
    ModuleNotFoundError: No module named 'axiom.brain.canary_submission_boundary'
"""

import os
import sys
import unittest
from dataclasses import dataclass
from pathlib import Path

_CORE_SRC = os.path.join(
    os.path.dirname(os.path.abspath(__file__)), "..", "..", "packages", "core", "src",
)
if _CORE_SRC not in sys.path:
    sys.path.insert(0, _CORE_SRC)

from axiom.brain.canary_execution_adapter import ExecutionRequest, ExecutionRunnerAdapter  # noqa: E402
from axiom.brain.canary_execution_lifecycle import (  # noqa: E402
    IllegalLifecycleTransitionError,
    ExecutionLifecycleGuard,
)
from axiom.brain.canary_execution_receipt import ExecutionReceiptBuilder  # noqa: E402
from axiom.brain.canary_submission_boundary import (  # noqa: E402
    SubmissionBoundary,
    SubmissionPackageRef,
)
from axiom.brain.canary_runtime_boundary import CanaryRuntimeBoundary  # noqa: E402
from axiom.brain.canary_controller import CanaryController  # noqa: E402


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------
@dataclass(frozen=True)
class _AuthContext:
    """授权上下文（携带 authorization_reference / verdict）。"""

    authorization_reference: str
    verdict: str = "confirmed"
    target: str = "ikuai8.com"


def _request(**kw) -> ExecutionRequest:
    base = dict(
        target_scope="ikuai8.com",
        authorized_context=_AuthContext(authorization_reference="auth-123", verdict="confirmed"),
        approved_methods=("GET", "HEAD"),
        audit_context={"events": []},
    )
    base.update(kw)
    return ExecutionRequest(**base)


class ExecutionLifecycleSubmissionContractTests(unittest.TestCase):
    """Execution Lifecycle + Submission Boundary 契约。"""

    def setUp(self) -> None:
        self.adapter = ExecutionRunnerAdapter()
        self.builder = ExecutionReceiptBuilder()
        self.lifecycle = ExecutionLifecycleGuard()
        self.submission = SubmissionBoundary()

    # ---- 事实 1：无 adapter → BLOCK ----
    def test_01_no_adapter_blocks(self) -> None:
        boundary = CanaryRuntimeBoundary()
        pkg = boundary.submit_execution(_request())
        self.assertEqual(pkg.status, "SUBMISSION_BLOCKED")

    # ---- 事实 2：合法 → SUBMISSION_PREPARED ----
    def test_02_valid_submitted(self) -> None:
        boundary = CanaryRuntimeBoundary(
            execution_adapter=self.adapter, receipt_builder=self.builder,
            lifecycle_guard=self.lifecycle, submission_boundary=self.submission,
        )
        pkg = boundary.submit_execution(_request())
        self.assertEqual(pkg.status, "SUBMISSION_PREPARED")
        self.assertTrue(pkg.submission_id)
        self.assertEqual(pkg.authorized_reference, "auth-123")

    # ---- 事实 3：lifecycle create → STARTED ----
    def test_03_lifecycle_create_started(self) -> None:
        record = self.lifecycle.create(_request())
        self.assertEqual(record.status, "LIFECYCLE_STARTED")

    # ---- 事实 4：lifecycle 正向转移 ----
    def test_04_lifecycle_forward_transitions(self) -> None:
        record = self.lifecycle.create(_request())
        record = self.lifecycle.transition(record, "LIFECYCLE_EXECUTING")
        record = self.lifecycle.transition(record, "LIFECYCLE_COMPLETED")
        record = self.lifecycle.transition(record, "LIFECYCLE_SUBMITTED")
        self.assertEqual(record.status, "LIFECYCLE_SUBMITTED")

    # ---- 事实 5：lifecycle 回退被拒 ----
    def test_05_lifecycle_rollback_rejected(self) -> None:
        record = self.lifecycle.create(_request())
        record = self.lifecycle.transition(record, "LIFECYCLE_EXECUTING")
        with self.assertRaises(IllegalLifecycleTransitionError):
            self.lifecycle.transition(record, "LIFECYCLE_STARTED")

    # ---- 事实 6：lifecycle 跨步被拒 ----
    def test_06_lifecycle_skip_rejected(self) -> None:
        record = self.lifecycle.create(_request())
        with self.assertRaises(IllegalLifecycleTransitionError):
            self.lifecycle.transition(record, "LIFECYCLE_COMPLETED")

    # ---- 事实 7：lifecycle 终态不可转移 ----
    def test_07_lifecycle_terminal_immutable(self) -> None:
        record = self.lifecycle.create(_request())
        record = self.lifecycle.transition(record, "LIFECYCLE_EXECUTING")
        record = self.lifecycle.transition(record, "LIFECYCLE_COMPLETED")
        record = self.lifecycle.transition(record, "LIFECYCLE_SUBMITTED")
        with self.assertRaises(IllegalLifecycleTransitionError):
            self.lifecycle.transition(record, "LIFECYCLE_EXECUTING")
        # BLOCKED 终态同样不可转移。
        blocked = self.lifecycle.transition(self.lifecycle.create(_request()), "LIFECYCLE_BLOCKED")
        with self.assertRaises(IllegalLifecycleTransitionError):
            self.lifecycle.transition(blocked, "LIFECYCLE_EXECUTING")

    # ---- 事实 8：submission immutable ----
    def test_08_submission_immutable(self) -> None:
        boundary = CanaryRuntimeBoundary(
            execution_adapter=self.adapter, receipt_builder=self.builder,
            lifecycle_guard=self.lifecycle, submission_boundary=self.submission,
        )
        pkg = boundary.submit_execution(_request())
        with self.assertRaises(AttributeError):
            pkg.submission_id = "x"  # type: ignore[misc]

    # ---- 事实 9：request 不被修改 ----
    def test_09_request_not_modified(self) -> None:
        req = _request()
        before_scope = req.target_scope
        before_ctx = req.authorized_context
        before_methods = req.approved_methods
        boundary = CanaryRuntimeBoundary(
            execution_adapter=self.adapter, receipt_builder=self.builder,
            lifecycle_guard=self.lifecycle, submission_boundary=self.submission,
        )
        boundary.submit_execution(req)
        self.assertEqual(req.target_scope, before_scope)
        self.assertIs(req.authorized_context, before_ctx)
        self.assertEqual(req.approved_methods, before_methods)

    # ---- 事实 10：verdict 不被修改 ----
    def test_10_verdict_not_modified(self) -> None:
        req = _request()
        verdict_before = req.authorized_context.verdict
        boundary = CanaryRuntimeBoundary(
            execution_adapter=self.adapter, receipt_builder=self.builder,
            lifecycle_guard=self.lifecycle, submission_boundary=self.submission,
        )
        boundary.submit_execution(req)
        self.assertEqual(req.authorized_context.verdict, verdict_before)

    # ---- 事实 11：scope 不扩大 ----
    def test_11_scope_not_expanded(self) -> None:
        boundary = CanaryRuntimeBoundary(
            execution_adapter=self.adapter, receipt_builder=self.builder,
            lifecycle_guard=self.lifecycle, submission_boundary=self.submission,
        )
        pkg = boundary.submit_execution(_request())
        self.assertEqual(pkg.target_scope, "ikuai8.com", "scope must pass through exactly (no expansion)")

    # ---- 事实 12：无 network import ----
    def test_12_no_network_imports(self) -> None:
        import axiom.brain.canary_execution_lifecycle as lc
        import axiom.brain.canary_submission_boundary as sb
        forbidden = {"requests", "httpx", "socket", "urllib"}
        self.assertTrue(forbidden.isdisjoint(set(vars(lc).keys())),
                        f"lifecycle network leaked: {forbidden & set(vars(lc).keys())}")
        self.assertTrue(forbidden.isdisjoint(set(vars(sb).keys())),
                        f"submission network leaked: {forbidden & set(vars(sb).keys())}")

    # ---- 事实 13：无 runner import ----
    def test_13_no_runner_imports(self) -> None:
        import axiom.brain.canary_execution_lifecycle as lc
        import axiom.brain.canary_submission_boundary as sb
        self.assertNotIn("run_targeted_audit", set(vars(lc).keys()),
                         "lifecycle module imports the Execution Runner")
        self.assertNotIn("run_targeted_audit", set(vars(sb).keys()),
                         "submission module imports the Execution Runner")

    # ---- 事实 14：Controller 委托 ----
    def test_14_controller_submit_delegates(self) -> None:
        controller = CanaryController()
        controller._runtime_boundary = CanaryRuntimeBoundary(
            execution_adapter=self.adapter, receipt_builder=self.builder,
            lifecycle_guard=self.lifecycle, submission_boundary=self.submission,
        )
        pkg = controller.submit_execution(_request())
        self.assertEqual(pkg.status, "SUBMISSION_PREPARED")

    def test_15_controller_no_reverse_imports(self) -> None:
        import axiom.brain.canary_controller as c
        leaked = {"canary_execution_lifecycle", "canary_submission_boundary",
                  "ExecutionLifecycleGuard", "SubmissionBoundary",
                  "SubmissionPackageRef", "ExecutionLifecycleRecord"}
        self.assertTrue(leaked.isdisjoint(set(vars(c).keys())),
                        f"controller leaks lifecycle/submission: {leaked & set(vars(c).keys())}")


if __name__ == "__main__":
    unittest.main()
