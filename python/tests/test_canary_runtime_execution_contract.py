# -*- coding: utf-8 -*-
"""
Real Canary Runtime Adapter 契约（Phase 9-E = Real Canary Runtime Adapter Contract）。

CanaryExecutionResult -> CanaryRuntimeExecutionAdapter.execute -> CanaryRuntimeExecutionResult。

本阶段只建立 Runtime Contract：只生成 CanaryRuntimeExecutionResult，不进入真实 Canary 执行。

禁止：network / filesystem / requests-httpx / socket / Finding / EvidenceStore write /
bounty submit / PromotionGate / IndependentVerifier。

依赖方向（单向，禁止 Controller 直接 import canary_runtime_execution）：
    Controller -> RuntimeBoundary -> CanaryRuntimeExecutionAdapter

事实 1（valid execution_result + runtime_mode → RUNTIME_EXECUTION_READY）：adapter.execute(valid request) → RUNTIME_EXECUTION_READY。
事实 2（request is None → BLOCK）：adapter.execute(None) → BLOCK。
事实 3（execution_result is None → BLOCK）：adapter.execute(execution_result=None request) → BLOCK。
事实 4（execution_result.status != EXECUTION_READY → BLOCK）：adapter.execute(无效 status execution_result) → BLOCK。
事实 5（runtime_mode missing → BLOCK）：adapter.execute(runtime_mode="" request) → BLOCK。
事实 6（frozen immutable）：CanaryRuntimeExecutionResult 为 frozen dataclass，赋值抛 AttributeError。
事实 7（Controller 不直接 import canary_runtime_execution）：Controller 不 import canary_runtime_execution。
事实 8（RuntimeBoundary 单向依赖）：RuntimeBoundary import canary_runtime_execution；Controller 不 import。
事实 9（RuntimeBoundary 委托）：RuntimeBoundary.prepare_canary_runtime_execution 委托 adapter.execute。
事实 10（adapter 未接线 → BLOCK）：RuntimeBoundary 未配 adapter → BLOCK。
事实 11（无 network）：本模块不 import requests/httpx/socket/urllib。
事实 12（无 filesystem）：本模块不 import os/json/Path；源码无 open(。
事实 13（不创建 Finding）：本模块不 import findings；源码无 Finding(。
事实 14（不提交 bounty）：本模块不引用 submit_bounty / bounty API。
事实 15（不调用 PromotionGate）：本模块不 import PromotionGate；源码无 .promote(。
事实 16（不调用 IndependentVerifier）：本模块不 import IndependentVerifier；源码无 .verify(。

RED 证明（实现前运行）：
    ModuleNotFoundError: No module named 'axiom.brain.canary_runtime_execution'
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


from axiom.brain.canary_runtime_execution import (  # noqa: E402
    RUNTIME_EXECUTION_READY,
    RUNTIME_EXECUTION_BLOCKED,
    CanaryRuntimeExecutionAdapter,
    CanaryRuntimeExecutionResult,
)
from axiom.brain.canary_execution import (  # noqa: E402
    EXECUTION_READY,
    CanaryExecutionResult,
)
from axiom.brain.canary_runtime_boundary import CanaryRuntimeBoundary  # noqa: E402
from axiom.brain.canary_controller import CanaryController  # noqa: E402


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------
def _execution_result(**kw) -> CanaryExecutionResult:
    base = dict(
        execution_status=EXECUTION_READY,
        target_identity="ikuai8.com",
        scope="all",
        evidence_reference="",
        reason="",
    )
    base.update(kw)
    return CanaryExecutionResult(**base)


def _request(execution_result: Any, runtime_mode: str = "dry-run") -> Any:
    from axiom.brain.canary_runtime_execution import CanaryRuntimeExecutionRequest
    return CanaryRuntimeExecutionRequest(execution_result=execution_result, runtime_mode=runtime_mode)


class CanaryRuntimeExecutionAdapterContractTests(unittest.TestCase):
    """Real Canary Runtime Adapter 契约。"""

    adapter = CanaryRuntimeExecutionAdapter()

    # ---- 事实 1：valid execution_result + runtime_mode → RUNTIME_EXECUTION_READY ----
    def test_01_valid_allows_ready(self) -> None:
        result = self.adapter.execute(_request(_execution_result()))
        self.assertEqual(result.execution_status, RUNTIME_EXECUTION_READY)
        self.assertEqual(result.target_identity, "ikuai8.com")
        self.assertEqual(result.scope, "all")

    # ---- 事实 2：request is None → BLOCK ----
    def test_02_missing_request_blocks(self) -> None:
        result = self.adapter.execute(None)
        self.assertEqual(result.execution_status, RUNTIME_EXECUTION_BLOCKED)

    # ---- 事实 3：execution_result is None → BLOCK ----
    def test_03_missing_execution_result_blocks(self) -> None:
        result = self.adapter.execute(_request(execution_result=None))
        self.assertEqual(result.execution_status, RUNTIME_EXECUTION_BLOCKED)

    # ---- 事实 4：execution_result.status != EXECUTION_READY → BLOCK ----
    def test_04_wrong_status_blocks(self) -> None:
        result = self.adapter.execute(_request(_execution_result(execution_status="BLOCK")))
        self.assertEqual(result.execution_status, RUNTIME_EXECUTION_BLOCKED)

    # ---- 事实 5：runtime_mode missing → BLOCK ----
    def test_05_missing_runtime_mode_blocks(self) -> None:
        result = self.adapter.execute(_request(_execution_result(), runtime_mode=""))
        self.assertEqual(result.execution_status, RUNTIME_EXECUTION_BLOCKED)

    # ---- 事实 6：frozen immutable ----
    def test_06_frozen_immutable(self) -> None:
        result = self.adapter.execute(_request(_execution_result()))
        with self.assertRaises(AttributeError):
            result.execution_status = "BLOCK"  # type: ignore[misc]

    # ---- 事实 7：Controller 不直接 import canary_runtime_execution ----
    def test_07_controller_no_direct_import(self) -> None:
        import axiom.brain.canary_controller as c
        leaked = {"canary_runtime_execution", "CanaryRuntimeExecutionAdapter",
                  "CanaryRuntimeExecutionResult", "CanaryRuntimeExecutionRequest"}
        self.assertTrue(leaked.isdisjoint(set(vars(c).keys())),
                        f"controller has canary_runtime_execution import: {leaked & set(vars(c).keys())}")

    # ---- 事实 8：RuntimeBoundary 单向依赖 ----
    def test_08_runtime_boundary_one_way_dependency(self) -> None:
        import axiom.brain.canary_runtime_boundary as rb
        import axiom.brain.canary_controller as c
        self.assertIn("CanaryRuntimeExecutionAdapter", set(vars(rb).keys()),
                      "runtime boundary must import canary_runtime_execution (one-way)")
        self.assertNotIn("canary_runtime_execution", set(vars(c).keys()),
                      "controller must NOT import canary_runtime_execution")

    # ---- 事实 9：RuntimeBoundary 委托 ----
    def test_09_runtime_boundary_delegates(self) -> None:
        boundary = CanaryRuntimeBoundary(canary_runtime_execution_adapter=CanaryRuntimeExecutionAdapter())
        result = boundary.prepare_canary_runtime_execution(_request(_execution_result()))
        self.assertEqual(result.execution_status, RUNTIME_EXECUTION_READY)

    # ---- 事实 10：adapter 未接线 → BLOCK ----
    def test_10_runtime_boundary_unwired_blocks(self) -> None:
        boundary = CanaryRuntimeBoundary()
        result = boundary.prepare_canary_runtime_execution(_request(_execution_result()))
        self.assertEqual(result.execution_status, RUNTIME_EXECUTION_BLOCKED)

    # ---- 事实 11：无 network ----
    def test_11_no_network(self) -> None:
        import axiom.brain.canary_runtime_execution as m
        forbidden = {"requests", "httpx", "socket", "urllib"}
        self.assertTrue(forbidden.isdisjoint(set(vars(m).keys())),
                        f"module network leaked: {forbidden & set(vars(m).keys())}")

    # ---- 事实 12：无 filesystem ----
    def test_12_no_filesystem(self) -> None:
        import axiom.brain.canary_runtime_execution as m
        for mod in ("os", "json", "Path"):
            self.assertNotIn(mod, set(vars(m).keys()), f"module imports {mod} (filesystem)")
        code_only = _strip_docstrings(inspect.getsource(m))
        self.assertNotIn("open(", code_only, "module reads a file")
        self.assertNotIn("authorized_canary.json", code_only,
                         "module references configs/local/authorized_canary.json in code")

    # ---- 事实 13：不创建 Finding ----
    def test_13_no_finding(self) -> None:
        import axiom.brain.canary_runtime_execution as m
        self.assertNotIn("findings", set(vars(m).keys()), "module imports findings")
        code_only = _strip_docstrings(inspect.getsource(m))
        self.assertNotIn("Finding(", code_only, "module creates Finding() directly")
        self.assertNotIn("FindingStore", code_only, "module references FindingStore")

    # ---- 事实 14：不提交 bounty ----
    def test_14_no_bounty(self) -> None:
        import axiom.brain.canary_runtime_execution as m
        forbidden = {"requests", "httpx", "socket", "urllib", "submit_bounty", "os", "json", "Path"}
        self.assertTrue(forbidden.isdisjoint(set(vars(m).keys())),
                        f"module bounty/fs leaked: {forbidden & set(vars(m).keys())}")
        code_only = _strip_docstrings(inspect.getsource(m))
        self.assertNotIn("submit_bounty(", code_only, "module calls external bounty submission")

    # ---- 事实 15：不调用 PromotionGate ----
    def test_15_no_promotion_gate(self) -> None:
        import axiom.brain.canary_runtime_execution as m
        self.assertNotIn("PromotionGate", set(vars(m).keys()), "module imports PromotionGate")
        code_only = _strip_docstrings(inspect.getsource(m))
        self.assertNotIn(".promote(", code_only, "module calls PromotionGate.promote()")

    # ---- 事实 16：不调用 IndependentVerifier ----
    def test_16_no_independent_verifier(self) -> None:
        import axiom.brain.canary_runtime_execution as m
        self.assertNotIn("IndependentVerifier", set(vars(m).keys()), "module imports IndependentVerifier")
        code_only = _strip_docstrings(inspect.getsource(m))
        self.assertNotIn(".verify(", code_only, "module calls IndependentVerifier.verify()")


if __name__ == "__main__":
    unittest.main()
