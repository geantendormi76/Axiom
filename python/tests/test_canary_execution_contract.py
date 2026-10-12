# -*- coding: utf-8 -*-
"""
Canary Execution Adapter 契约（Phase 9-D = Real Canary Execution Contract）。

CanaryExecutionRequest -> CanaryExecutionAdapter.generate -> CanaryExecutionResult。

本阶段只建立 Execution Contract：只生成 CanaryExecutionResult，不进入真实 Canary 执行。

Authorization 已由上游完成（HumanAuthorizationDecision -> RealPromotionExecutionResult ->
CanaryAuthorizationReceipt -> CanaryExecutionPlan），本阶段不重复授权、不新增 authorization 字段。

严格限制：
  - 不修改 Phase 9-B authorization / Phase 9-C execution preparation。
  - 不复制 scope / identity 校验。
  - 不调用 bounty API；不创建 Finding；不提交 Evidence；不触碰真实网络。

禁止：requests / httpx / socket / urllib / filesystem / open() / Finding() / FindingStore /
PromotionGate / IndependentVerifier / bounty submission。

依赖方向（单向，禁止 Controller 直接 import canary_execution）：
    Controller -> RuntimeBoundary -> CanaryExecutionAdapter

事实 1（valid plan + mode → EXECUTION_READY）：adapter.generate(valid request) → EXECUTION_READY。
事实 2（request is None → BLOCK）：adapter.generate(None) → BLOCK。
事实 3（execution_plan is None → BLOCK）：adapter.generate(plan=None request) → BLOCK。
事实 4（execution_mode empty → BLOCK）：adapter.generate(mode="" request) → BLOCK。
事实 5（preparation_status != PREPARATION_READY → BLOCK）：adapter.generate(无效 status plan) → BLOCK。
事实 6（frozen immutable）：CanaryExecutionResult 为 frozen dataclass，赋值抛 AttributeError。
事实 7（Controller 不直接 import canary_execution）：Controller 不 import canary_execution。
事实 8（RuntimeBoundary 单向依赖）：RuntimeBoundary import canary_execution；Controller 不 import。
事实 9（RuntimeBoundary 委托）：RuntimeBoundary.prepare_canary_execution 委托 adapter.generate。
事实 10（adapter 未接线 → BLOCK）：RuntimeBoundary 未配 adapter → BLOCK。
事实 11（无 network）：本模块不 import requests/httpx/socket/urllib。
事实 12（无 filesystem）：本模块不 import os/json/Path；源码无 open(。
事实 13（不创建 Finding）：本模块不 import findings；源码无 Finding(。
事实 14（不提交 bounty）：本模块不引用 submit_bounty / bounty API。
事实 15（不调用 PromotionGate）：本模块不 import PromotionGate；源码无 .promote(。
事实 16（不调用 IndependentVerifier）：本模块不 import IndependentVerifier；源码无 .verify(。

RED 证明（实现前运行）：
    ModuleNotFoundError: No module named 'axiom.brain.canary_execution'
"""

import os
import re
import sys
import unittest
import inspect
from typing import Any

_CORE_SRC = os.path.join(
    os.path.dirname(os.path.abspath(__file__)), "..", "..", "packages", "core", "src",
)
if _CORE_SRC not in sys.path:
    sys.path.insert(0, _CORE_SRC)


def _strip_docstrings(source: str) -> str:
    """移除所有 triple-quote 字符串（docstring），仅保留代码文本避免 docstring 假阳性。"""
    return re.sub(r'""".*?"""', '', source, flags=re.S)


from axiom.brain.canary_execution import (  # noqa: E402
    EXECUTION_READY,
    EXECUTION_BLOCKED,
    CanaryExecutionAdapter,
    CanaryExecutionResult,
)
from axiom.brain.canary_execution_preparation import (  # noqa: E402
    PREPARATION_READY,
    CanaryExecutionPlan,
)
from axiom.brain.canary_runtime_boundary import CanaryRuntimeBoundary  # noqa: E402
from axiom.brain.canary_controller import CanaryController  # noqa: E402


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------
def _plan(**kw) -> CanaryExecutionPlan:
    base = dict(
        target_identity="ikuai8.com",
        scope="all",
        expiration="2099-12-31T23:59:59Z",
        preparation_status=PREPARATION_READY,
        reason="",
    )
    base.update(kw)
    return CanaryExecutionPlan(**base)


def _request(execution_plan: Any, execution_mode: str = "dry-run") -> Any:
    from axiom.brain.canary_execution import CanaryExecutionRequest
    return CanaryExecutionRequest(execution_plan=execution_plan, execution_mode=execution_mode)


class CanaryExecutionAdapterContractTests(unittest.TestCase):
    """Canary Execution Adapter 契约。"""

    adapter = CanaryExecutionAdapter()

    # ---- 事实 1：valid plan + mode → EXECUTION_READY ----
    def test_01_valid_allows_ready(self) -> None:
        result = self.adapter.generate(_request(_plan()))
        self.assertEqual(result.execution_status, EXECUTION_READY)
        self.assertEqual(result.target_identity, "ikuai8.com")
        self.assertEqual(result.scope, "all")

    # ---- 事实 2：request is None → BLOCK ----
    def test_02_missing_request_blocks(self) -> None:
        result = self.adapter.generate(None)
        self.assertEqual(result.execution_status, EXECUTION_BLOCKED)

    # ---- 事实 3：execution_plan is None → BLOCK ----
    def test_03_missing_plan_blocks(self) -> None:
        result = self.adapter.generate(_request(execution_plan=None))
        self.assertEqual(result.execution_status, EXECUTION_BLOCKED)

    # ---- 事实 4：execution_mode empty → BLOCK ----
    def test_04_missing_mode_blocks(self) -> None:
        result = self.adapter.generate(_request(_plan(), execution_mode=""))
        self.assertEqual(result.execution_status, EXECUTION_BLOCKED)

    # ---- 事实 5：preparation_status != PREPARATION_READY → BLOCK ----
    def test_05_invalid_preparation_status_blocks(self) -> None:
        result = self.adapter.generate(_request(_plan(preparation_status="BLOCK")))
        self.assertEqual(result.execution_status, EXECUTION_BLOCKED)

    # ---- 事实 6：frozen immutable ----
    def test_06_frozen_immutable(self) -> None:
        result = self.adapter.generate(_request(_plan()))
        with self.assertRaises(AttributeError):
            result.execution_status = "BLOCK"  # type: ignore[misc]

    # ---- 事实 7：Controller 不直接 import canary_execution ----
    def test_07_controller_no_direct_import(self) -> None:
        import axiom.brain.canary_controller as c
        leaked = {"canary_execution", "CanaryExecutionAdapter",
                  "CanaryExecutionResult", "CanaryExecutionRequest"}
        self.assertTrue(leaked.isdisjoint(set(vars(c).keys())),
                        f"controller has canary_execution import: {leaked & set(vars(c).keys())}")

    # ---- 事实 8：RuntimeBoundary 单向依赖 ----
    def test_08_runtime_boundary_one_way_dependency(self) -> None:
        import axiom.brain.canary_runtime_boundary as rb
        import axiom.brain.canary_controller as c
        self.assertIn("CanaryExecutionAdapter", set(vars(rb).keys()),
                      "runtime boundary must import canary_execution (one-way)")
        self.assertNotIn("canary_execution", set(vars(c).keys()),
                      "controller must NOT import canary_execution")

    # ---- 事实 9：RuntimeBoundary 委托 ----
    def test_09_runtime_boundary_delegates(self) -> None:
        boundary = CanaryRuntimeBoundary(canary_execution_adapter=CanaryExecutionAdapter())
        result = boundary.prepare_canary_execution(_request(_plan()))
        self.assertEqual(result.execution_status, EXECUTION_READY)

    # ---- 事实 10：adapter 未接线 → BLOCK ----
    def test_10_runtime_boundary_unwired_blocks(self) -> None:
        boundary = CanaryRuntimeBoundary()
        result = boundary.prepare_canary_execution(_request(_plan()))
        self.assertEqual(result.execution_status, EXECUTION_BLOCKED)

    # ---- 事实 11：无 network ----
    def test_11_no_network(self) -> None:
        import axiom.brain.canary_execution as m
        forbidden = {"requests", "httpx", "socket", "urllib"}
        self.assertTrue(forbidden.isdisjoint(set(vars(m).keys())),
                        f"module network leaked: {forbidden & set(vars(m).keys())}")

    # ---- 事实 12：无 filesystem ----
    def test_12_no_filesystem(self) -> None:
        import axiom.brain.canary_execution as m
        for mod in ("os", "json", "Path"):
            self.assertNotIn(mod, set(vars(m).keys()), f"module imports {mod} (filesystem)")
        code_only = _strip_docstrings(inspect.getsource(m))
        self.assertNotIn("open(", code_only, "module reads a file")
        self.assertNotIn("authorized_canary.json", code_only,
                         "module references configs/local/authorized_canary.json in code")

    # ---- 事实 13：不创建 Finding ----
    def test_13_no_finding(self) -> None:
        import axiom.brain.canary_execution as m
        self.assertNotIn("findings", set(vars(m).keys()), "module imports findings")
        code_only = _strip_docstrings(inspect.getsource(m))
        self.assertNotIn("Finding(", code_only, "module creates Finding() directly")
        self.assertNotIn("FindingStore", code_only, "module references FindingStore")

    # ---- 事实 14：不提交 bounty ----
    def test_14_no_bounty(self) -> None:
        import axiom.brain.canary_execution as m
        forbidden = {"requests", "httpx", "socket", "urllib", "submit_bounty", "os", "json", "Path"}
        self.assertTrue(forbidden.isdisjoint(set(vars(m).keys())),
                        f"module bounty/fs leaked: {forbidden & set(vars(m).keys())}")
        code_only = _strip_docstrings(inspect.getsource(m))
        self.assertNotIn("submit_bounty(", code_only, "module calls external bounty submission")

    # ---- 事实 15：不调用 PromotionGate ----
    def test_15_no_promotion_gate(self) -> None:
        import axiom.brain.canary_execution as m
        self.assertNotIn("PromotionGate", set(vars(m).keys()), "module imports PromotionGate")
        code_only = _strip_docstrings(inspect.getsource(m))
        self.assertNotIn(".promote(", code_only, "module calls PromotionGate.promote()")

    # ---- 事实 16：不调用 IndependentVerifier ----
    def test_16_no_independent_verifier(self) -> None:
        import axiom.brain.canary_execution as m
        self.assertNotIn("IndependentVerifier", set(vars(m).keys()), "module imports IndependentVerifier")
        code_only = _strip_docstrings(inspect.getsource(m))
        self.assertNotIn(".verify(", code_only, "module calls IndependentVerifier.verify()")


if __name__ == "__main__":
    unittest.main()
