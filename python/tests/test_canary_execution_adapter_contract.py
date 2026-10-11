# -*- coding: utf-8 -*-
"""
ExecutionRunnerAdapter 执行 Runner 调用边界契约（AT37-40）。

对齐 Phase 6 Execution Runner Boundary Contract：

    ExecutionRequest（已授权且已通过 gate 的 execution request）
          |
          v
    ExecutionRunnerAdapter（本模块：转换，不调用 runner）
          |
          v
    ExecutionContractRef（frozen；调用契约引用）

依赖方向（单向）：
    Controller -> RuntimeBoundary -> ExecutionAdapter

    禁止：Controller import execution adapter（Controller 仅委托 RuntimeBoundary）。

事实 1（无 adapter → BLOCK）：RuntimeBoundary 未配 adapter 时，prepare_execution(request)
    返回 ExecutionContractRef(status="BLOCK")。
事实 2（adapter → CONTRACT_READY）：配 adapter 时，prepare_execution(request) 返回
    ExecutionContractRef(status="CONTRACT_READY")。
事实 3（contract 不可变）：ExecutionContractRef 为 frozen dataclass，赋值抛 AttributeError。
事实 4（request 不被修改）：adapter.prepare 后 ExecutionRequest 字段不变。
事实 5（verdict 不被修改）：adapter.prepare 后 authorized_context.verdict 不变。
事实 6（scope 不被修改）：contract.target_scope 与 request.target_scope 精确一致（不扩大）。
事实 7（无 network import）：模块命名空间不含 requests/httpx/socket/urllib。
事实 8（无 runner import）：模块不 import run_targeted_audit。

禁止 adapter：调 runner / 网络 / retry / auto-approve / scope 扩大。
禁止重复已有 AT25-36 测试覆盖：本文件只测「Execution 调用边界」（adapter 转换 +
runtime boundary prepare_execution 注入点 + 不修改 request/verdict/scope）。

RED 证明（实现前运行）：
    ModuleNotFoundError: No module named 'axiom.brain.canary_execution_adapter'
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

from axiom.brain.canary_execution_adapter import (  # noqa: E402
    ExecutionContractRef,
    ExecutionRequest,
    ExecutionRunnerAdapter,
)
from axiom.brain.canary_runtime_boundary import CanaryRuntimeBoundary  # noqa: E402
from axiom.brain.canary_controller import CanaryController  # noqa: E402


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------
@dataclass(frozen=True)
class _AuthContext:
    """授权上下文（携带 verdict，用于验证 verdict 不被修改）。"""

    target: str
    verdict: str = "confirmed"
    tenant: str = "t1"


def _request(**kw) -> ExecutionRequest:
    """构造一个合法 ExecutionRequest（可覆盖字段）。"""
    base = dict(
        target_scope="ikuai8.com",
        authorized_context=_AuthContext(target="ikuai8.com", verdict="confirmed"),
        approved_methods=("GET", "HEAD"),
        audit_context={"events": []},
    )
    base.update(kw)
    return ExecutionRequest(**base)


class ExecutionRunnerBoundaryContractTests(unittest.TestCase):
    """ExecutionRunnerAdapter 执行调用边界契约。"""

    def setUp(self) -> None:
        self.adapter = ExecutionRunnerAdapter()

    # ---- 事实 1：无 adapter → BLOCK ----
    def test_01_runtime_boundary_no_adapter_blocks(self) -> None:
        boundary = CanaryRuntimeBoundary()  # 未配 execution_adapter
        contract = boundary.prepare_execution(_request())
        self.assertEqual(contract.status, "BLOCK")
        self.assertIn("no execution adapter", contract.reason)

    # ---- 事实 2：adapter → CONTRACT_READY ----
    def test_02_runtime_boundary_with_adapter_ready(self) -> None:
        boundary = CanaryRuntimeBoundary(execution_adapter=self.adapter)
        contract = boundary.prepare_execution(_request())
        self.assertEqual(contract.status, "CONTRACT_READY")
        self.assertTrue(contract.contract_id)
        self.assertEqual(contract.target_scope, "ikuai8.com")
        self.assertEqual(contract.approved_methods, ("GET", "HEAD"))

    # ---- 事实 3：contract 不可变 ----
    def test_03_contract_immutable(self) -> None:
        contract = self.adapter.prepare(_request())
        with self.assertRaises(AttributeError):
            contract.contract_id = "x"  # type: ignore[misc]

    # ---- 事实 4：request 不被修改 ----
    def test_04_request_not_modified(self) -> None:
        req = _request()
        before_scope = req.target_scope
        before_methods = req.approved_methods
        before_ctx = req.authorized_context
        before_audit = req.audit_context
        self.adapter.prepare(req)
        self.assertEqual(req.target_scope, before_scope)
        self.assertEqual(req.approved_methods, before_methods)
        self.assertIs(req.authorized_context, before_ctx)
        self.assertIs(req.audit_context, before_audit)

    # ---- 事实 5：verdict 不被修改 ----
    def test_05_verdict_not_modified(self) -> None:
        req = _request()
        verdict_before = req.authorized_context.verdict
        self.adapter.prepare(req)
        self.assertEqual(req.authorized_context.verdict, verdict_before)
        # contract 不伪造 verdict（ExecutionContractRef 无 verdict 字段）。
        self.assertNotIn("verdict", set(vars(self.adapter.prepare(_request())).keys()))

    # ---- 事实 6：scope 不被修改 ----
    def test_06_scope_not_modified(self) -> None:
        contract = self.adapter.prepare(_request(target_scope="ikuai8.com"))
        self.assertEqual(contract.target_scope, "ikuai8.com",
                         "scope must pass through exactly (no expansion)")

    # ---- 事实 7：无 network import ----
    def test_07_no_network_imports(self) -> None:
        import axiom.brain.canary_execution_adapter as mod
        forbidden = {"requests", "httpx", "socket", "urllib"}
        self.assertTrue(forbidden.isdisjoint(set(vars(mod).keys())),
                        f"network modules leaked: {forbidden & set(vars(mod).keys())}")

    # ---- 事实 8：无 runner import ----
    def test_08_no_runner_imports(self) -> None:
        import axiom.brain.canary_execution_adapter as mod
        self.assertNotIn("run_targeted_audit", set(vars(mod).keys()),
                         "execution adapter imports the Execution Runner")

    # ---- adapter Fail-Closed（边界契约完整性）----
    def test_09_adapter_missing_request_blocks(self) -> None:
        contract = self.adapter.prepare(None)
        self.assertEqual(contract.status, "BLOCK")
        self.assertIn("missing execution request", contract.reason)

    def test_10_adapter_missing_scope_blocks(self) -> None:
        contract = self.adapter.prepare(_request(target_scope=""))
        self.assertEqual(contract.status, "BLOCK")
        self.assertIn("missing target scope", contract.reason)

    def test_11_adapter_missing_methods_blocks(self) -> None:
        contract = self.adapter.prepare(_request(approved_methods=()))
        self.assertEqual(contract.status, "BLOCK")
        self.assertIn("no approved methods", contract.reason)

    # ---- Controller 委托（仅新增边界行为）----
    def test_12_controller_prepare_execution_delegates(self) -> None:
        controller = CanaryController()
        controller._runtime_boundary = CanaryRuntimeBoundary(execution_adapter=self.adapter)
        contract = controller.prepare_execution(_request())
        self.assertEqual(contract.status, "CONTRACT_READY")

    def test_13_controller_no_reverse_execution_adapter_import(self) -> None:
        import axiom.brain.canary_controller as c
        self.assertNotIn("canary_execution_adapter", set(vars(c).keys()),
                         "controller must not import the execution adapter directly")
        self.assertNotIn("ExecutionRunnerAdapter", set(vars(c).keys()))


if __name__ == "__main__":
    unittest.main()
