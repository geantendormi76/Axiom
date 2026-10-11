# -*- coding: utf-8 -*-
"""
ExecutionReceipt 运行时闭环契约（AT41-45）。

对齐 Phase 6 AT41-45：ExecutionContractRef → Authorization Binding → Evidence Receipt。

依赖方向（单向，禁止 Controller 直接调用 Runner / 直接 import receipt adapter）：
    Controller -> RuntimeBoundary -> ExecutionAdapter -> ExecutionReceiptBuilder

事实 1（无 adapter → BLOCK）：RuntimeBoundary 未配 execution_adapter 时，
    finalize_execution(request) 返回 EvidenceReceipt(status="BLOCK")。
事实 2（adapter 配置 → RECEIPT_READY）：配 adapter + receipt_builder 时，
    finalize_execution(request) 返回 EvidenceReceipt(status="RECEIPT_READY")。
事实 3（contract 未就绪 → BLOCK）：adapter 返回非 CONTRACT_READY → BLOCK。
事实 4（缺 authorization → BLOCK）：authorized_context 缺失 → BLOCK。
事实 5（receipt 不可变）：EvidenceReceipt 为 frozen dataclass，赋值抛 AttributeError。
事实 6（request 不被修改）：finalize_execution 后 ExecutionRequest 字段不变。
事实 7（verdict 不被修改）：authorized_context.verdict 不变。
事实 8（scope 不扩大）：AuthorizationBindingRecord.target_scope 与 request.target_scope
    精确一致。
事实 9（无 network import）：receipt 模块命名空间干净。
事实 10（无 runner import）：receipt 模块不 import run_targeted_audit。
事实 11（Controller 委托）：Controller.finalize_execution 委托 RuntimeBoundary → RECEIPT_READY。
事实 12（Controller 无反向 receipt import）：Controller 不直接 import canary_execution_receipt。

禁止：实现真实 Runner / 触网 / scope 扩大 / 修改 authorization / 修改 verdict。
禁止重复已有 AT25-40 测试覆盖：本文件只测「ExecutionContractRef → AuthorizationBinding →
EvidenceReceipt 闭环」（receipt_builder 装配 + runtime boundary finalize_execution 注入点
+ 不修改 request/verdict/scope）。

RED 证明（实现前运行）：
    ModuleNotFoundError: No module named 'axiom.brain.canary_execution_receipt'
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
from axiom.brain.canary_execution_receipt import (  # noqa: E402
    AuthorizationBindingRecord,
    EvidenceReceipt,
    ExecutionReceiptBuilder,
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


class ExecutionReceiptContractTests(unittest.TestCase):
    """ExecutionReceipt 运行时闭环契约。"""

    def setUp(self) -> None:
        self.adapter = ExecutionRunnerAdapter()
        self.builder = ExecutionReceiptBuilder()

    # ---- 事实 1：无 adapter → BLOCK ----
    def test_01_no_adapter_blocks(self) -> None:
        boundary = CanaryRuntimeBoundary()
        receipt = boundary.finalize_execution(_request())
        self.assertEqual(receipt.status, "BLOCK")

    # ---- 事实 2：adapter 配置 → RECEIPT_READY ----
    def test_02_adapter_ready_receipt(self) -> None:
        boundary = CanaryRuntimeBoundary(
            execution_adapter=self.adapter, receipt_builder=self.builder,
        )
        receipt = boundary.finalize_execution(_request())
        self.assertEqual(receipt.status, "RECEIPT_READY")
        self.assertTrue(receipt.receipt_id)
        self.assertEqual(receipt.authorized_reference, "auth-123")
        # contract_id 由 adapter 对 target_scope|approved_methods 派生（非空）。
        self.assertTrue(receipt.contract_id)

    # ---- 事实 3：contract 未就绪 → BLOCK ----
    def test_03_contract_not_ready_blocks(self) -> None:
        class _BlockAdapter:
            def prepare(self, request):
                return ExecutionContractRef_block()

        boundary = CanaryRuntimeBoundary(execution_adapter=_BlockAdapter(), receipt_builder=self.builder)
        receipt = boundary.finalize_execution(_request())
        self.assertEqual(receipt.status, "BLOCK")

    # ---- 事实 4：缺 authorization → BLOCK ----
    def test_04_missing_authorization_blocks(self) -> None:
        boundary = CanaryRuntimeBoundary(
            execution_adapter=self.adapter, receipt_builder=self.builder,
        )
        receipt = boundary.finalize_execution(_request(authorized_context=None))
        self.assertEqual(receipt.status, "BLOCK")

    # ---- 事实 5：receipt 不可变 ----
    def test_05_receipt_immutable(self) -> None:
        boundary = CanaryRuntimeBoundary(
            execution_adapter=self.adapter, receipt_builder=self.builder,
        )
        receipt = boundary.finalize_execution(_request())
        with self.assertRaises(AttributeError):
            receipt.receipt_id = "x"  # type: ignore[misc]

    # ---- 事实 6：request 不被修改 ----
    def test_06_request_not_modified(self) -> None:
        req = _request()
        before_scope = req.target_scope
        before_ctx = req.authorized_context
        before_methods = req.approved_methods
        boundary = CanaryRuntimeBoundary(
            execution_adapter=self.adapter, receipt_builder=self.builder,
        )
        boundary.finalize_execution(req)
        self.assertEqual(req.target_scope, before_scope)
        self.assertIs(req.authorized_context, before_ctx)
        self.assertEqual(req.approved_methods, before_methods)

    # ---- 事实 7：verdict 不被修改 ----
    def test_07_verdict_not_modified(self) -> None:
        req = _request()
        verdict_before = req.authorized_context.verdict
        boundary = CanaryRuntimeBoundary(
            execution_adapter=self.adapter, receipt_builder=self.builder,
        )
        boundary.finalize_execution(req)
        self.assertEqual(req.authorized_context.verdict, verdict_before)

    # ---- 事实 8：scope 不扩大 ----
    def test_08_scope_not_expanded(self) -> None:
        auth = self.builder.bind_authorization(
            _ContractReady(), _request().authorized_context,
        )
        self.assertEqual(auth.target_scope, "ikuai8.com", "scope must pass through exactly (no expansion)")

    # ---- 事实 9：无 network import ----
    def test_09_no_network_imports(self) -> None:
        import axiom.brain.canary_execution_receipt as mod
        forbidden = {"requests", "httpx", "socket", "urllib"}
        self.assertTrue(forbidden.isdisjoint(set(vars(mod).keys())),
                        f"network modules leaked: {forbidden & set(vars(mod).keys())}")

    # ---- 事实 10：无 runner import ----
    def test_10_no_runner_imports(self) -> None:
        import axiom.brain.canary_execution_receipt as mod
        self.assertNotIn("run_targeted_audit", set(vars(mod).keys()),
                         "receipt module imports the Execution Runner")

    # ---- 事实 11：Controller 委托 ----
    def test_11_controller_finalize_execution_delegates(self) -> None:
        controller = CanaryController()
        controller._runtime_boundary = CanaryRuntimeBoundary(
            execution_adapter=self.adapter, receipt_builder=self.builder,
        )
        receipt = controller.finalize_execution(_request())
        self.assertEqual(receipt.status, "RECEIPT_READY")

    def test_12_controller_no_reverse_receipt_import(self) -> None:
        import axiom.brain.canary_controller as c
        self.assertNotIn("canary_execution_receipt", set(vars(c).keys()),
                         "controller must not import the receipt module directly")
        self.assertNotIn("EvidenceReceipt", set(vars(c).keys()))


# ---------------------------------------------------------------------------
# 测试辅助（非生产代码）
# ---------------------------------------------------------------------------
class _ContractReady:
    """最小 contract 替身（status=CONTRACT_READY）。"""

    status = "CONTRACT_READY"
    contract_id = "contract-xyz"
    target_scope = "ikuai8.com"


class ExecutionContractRef_block:
    """最小 BLOCK contract 替身。"""

    status = "BLOCK"
    contract_id = ""
    target_scope = ""


if __name__ == "__main__":
    unittest.main()
