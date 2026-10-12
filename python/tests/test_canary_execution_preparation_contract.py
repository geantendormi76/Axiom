# -*- coding: utf-8 -*-
"""
Authorized Canary Execution Preparation 契约（Phase 9-C）。

在 CanaryAuthorizationReceipt 与未来 Real Canary Execution 之间建立最小执行准备层：
CanaryAuthorizationReceipt -> CanaryExecutionPreparationBoundary -> CanaryExecutionPlan。

本阶段只生成执行计划，不执行 Canary、不访问真实目标。

严格限制：
  - 不执行 Canary；不访问真实目标；不做网络请求；不读取 filesystem。
  - 不创建 Finding；不访问 FindingStore；不调用 PromotionGate；不调用 IndependentVerifier；不提交 bounty。
  - 不新增新 Boundary；不提前进入 Real Canary Execution。

依赖方向（单向，禁止 Controller 直接 import 本模块）：
    Controller -> RuntimeBoundary -> CanaryExecutionPreparationBoundary

事实 1（valid authorization → PREPARATION_READY）：boundary.evaluate(valid receipt) → PREPARATION_READY。
事实 2（authorization receipt 缺失 → BLOCK）：boundary.evaluate(None) → BLOCK。
事实 3（status 非授权 → BLOCK）：boundary.evaluate(非授权 receipt) → BLOCK。
事实 4（target_identity 缺失 → BLOCK）：receipt 缺 target_identity → BLOCK。
事实 5（scope 缺失 → BLOCK）：receipt 缺 scope → BLOCK。
事实 6（expiration 缺失 → BLOCK）：receipt 缺 expiration → BLOCK。
事实 7（frozen immutable）：CanaryExecutionPlan 为 frozen dataclass，赋值抛 AttributeError。
事实 8（Controller 不直接 import 本模块）：Controller 不 import canary_execution_preparation。
事实 9（RuntimeBoundary 单向依赖）：RuntimeBoundary import 本模块；Controller 不 import。
事实 10（RuntimeBoundary 委托）：RuntimeBoundary.prepare_canary_execution_plan_receipt 委托本边界。
事实 11（未接线 → BLOCK）：RuntimeBoundary 未配本边界 → BLOCK。
事实 12（无 network）：本模块不 import requests/httpx/socket/urllib。
事实 13（无 filesystem）：本模块不 import os/json/Path；源码无 open(。
事实 14（不创建 Finding）：本模块不 import findings；源码无 Finding(。
事实 15（不提交 bounty）：本模块不引用 submit_bounty / bounty API。

RED 证明（实现前运行）：
    ModuleNotFoundError: No module named 'axiom.brain.canary_execution_preparation'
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


from axiom.brain.canary_execution_preparation import (  # noqa: E402
    PREPARATION_READY,
    PREPARATION_BLOCKED,
    CanaryExecutionPreparationBoundary,
    CanaryExecutionPlan,
)
from axiom.brain.canary_authorized_config import (  # noqa: E402
    CanaryAuthorizationReceipt,
)
from axiom.brain.canary_runtime_boundary import CanaryRuntimeBoundary  # noqa: E402
from axiom.brain.canary_controller import CanaryController  # noqa: E402


# Phase 9-B 产出的授权就绪状态值（透传）。
_AUTHORIZED_STATUS = "CANARY_AUTHORIZATION_READY"


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------
def _receipt(**kw) -> CanaryAuthorizationReceipt:
    base = dict(
        target_identity="ikuai8.com",
        scope="all",
        expiration="2099-12-31T23:59:59Z",
        authorization_status=_AUTHORIZED_STATUS,
        reason="",
    )
    base.update(kw)
    return CanaryAuthorizationReceipt(**base)


class CanaryExecutionPreparationBoundaryContractTests(unittest.TestCase):
    """Authorized Canary Execution Preparation 契约。"""

    # ---- 事实 1：valid authorization → PREPARATION_READY ----
    def test_01_valid_allows_ready(self) -> None:
        boundary = CanaryExecutionPreparationBoundary()
        result = boundary.evaluate(_receipt())
        self.assertEqual(result.preparation_status, PREPARATION_READY)
        self.assertEqual(result.target_identity, "ikuai8.com")
        self.assertEqual(result.scope, "all")
        self.assertIsNotNone(result.expiration)

    # ---- 事实 2：authorization receipt 缺失 → BLOCK ----
    def test_02_missing_receipt_blocks(self) -> None:
        boundary = CanaryExecutionPreparationBoundary()
        result = boundary.evaluate(None)
        self.assertEqual(result.preparation_status, PREPARATION_BLOCKED)

    # ---- 事实 3：status 非授权 → BLOCK ----
    def test_03_wrong_status_blocks(self) -> None:
        boundary = CanaryExecutionPreparationBoundary()
        result = boundary.evaluate(_receipt(authorization_status="BLOCK"))
        self.assertEqual(result.preparation_status, PREPARATION_BLOCKED)

    # ---- 事实 4：target_identity 缺失 → BLOCK ----
    def test_04_missing_identity_blocks(self) -> None:
        boundary = CanaryExecutionPreparationBoundary()
        result = boundary.evaluate(_receipt(target_identity=""))
        self.assertEqual(result.preparation_status, PREPARATION_BLOCKED)

    # ---- 事实 5：scope 缺失 → BLOCK ----
    def test_05_missing_scope_blocks(self) -> None:
        boundary = CanaryExecutionPreparationBoundary()
        result = boundary.evaluate(_receipt(scope=""))
        self.assertEqual(result.preparation_status, PREPARATION_BLOCKED)

    # ---- 事实 6：expiration 缺失 → BLOCK ----
    def test_06_missing_expiration_blocks(self) -> None:
        boundary = CanaryExecutionPreparationBoundary()
        result = boundary.evaluate(_receipt(expiration=""))
        self.assertEqual(result.preparation_status, PREPARATION_BLOCKED)

    # ---- 事实 7：frozen immutable ----
    def test_07_frozen_immutable(self) -> None:
        boundary = CanaryExecutionPreparationBoundary()
        result = boundary.evaluate(_receipt())
        with self.assertRaises(AttributeError):
            result.preparation_status = "BLOCK"  # type: ignore[misc]

    # ---- 事实 8：Controller 不直接 import 本模块 ----
    def test_08_controller_no_direct_import(self) -> None:
        import axiom.brain.canary_controller as c
        leaked = {"canary_execution_preparation", "CanaryExecutionPreparationBoundary",
                  "CanaryExecutionPlan", "CanaryExecutionPreparationRequest"}
        self.assertTrue(leaked.isdisjoint(set(vars(c).keys())),
                        f"controller has execution_preparation import: {leaked & set(vars(c).keys())}")

    # ---- 事实 9：RuntimeBoundary 单向依赖 ----
    def test_09_runtime_boundary_one_way_dependency(self) -> None:
        import axiom.brain.canary_runtime_boundary as rb
        import axiom.brain.canary_controller as c
        self.assertIn("CanaryExecutionPreparationBoundary", set(vars(rb).keys()),
                      "runtime boundary must import the execution preparation boundary (one-way)")
        self.assertNotIn("canary_execution_preparation", set(vars(c).keys()),
                      "controller must NOT import the execution preparation module")

    # ---- 事实 10：RuntimeBoundary 委托 ----
    def test_10_runtime_boundary_delegates(self) -> None:
        boundary = CanaryRuntimeBoundary(
            execution_preparation_boundary=CanaryExecutionPreparationBoundary())
        result = boundary.prepare_canary_execution_plan_receipt(_receipt())
        self.assertEqual(result.preparation_status, PREPARATION_READY)

    # ---- 事实 11：未接线 → BLOCK ----
    def test_12_runtime_boundary_unwired_blocks(self) -> None:
        boundary = CanaryRuntimeBoundary()
        result = boundary.prepare_canary_execution_plan_receipt(_receipt())
        self.assertEqual(result.preparation_status, PREPARATION_BLOCKED)

    # ---- 事实 12：无 network ----
    def test_13_no_network(self) -> None:
        import axiom.brain.canary_execution_preparation as m
        forbidden = {"requests", "httpx", "socket", "urllib"}
        self.assertTrue(forbidden.isdisjoint(set(vars(m).keys())),
                        f"module network leaked: {forbidden & set(vars(m).keys())}")

    # ---- 事实 13：无 filesystem ----
    def test_14_no_filesystem(self) -> None:
        import axiom.brain.canary_execution_preparation as m
        for mod in ("os", "json", "Path"):
            self.assertNotIn(mod, set(vars(m).keys()), f"module imports {mod} (filesystem)")
        code_only = _strip_docstrings(inspect.getsource(m))
        self.assertNotIn("open(", code_only, "module reads a file")

    # ---- 事实 14：不创建 Finding ----
    def test_15_no_finding_creation(self) -> None:
        import axiom.brain.canary_execution_preparation as m
        self.assertNotIn("findings", set(vars(m).keys()), "module imports findings")
        code_only = _strip_docstrings(inspect.getsource(m))
        self.assertNotIn("Finding(", code_only, "module creates Finding() directly")

    # ---- 事实 15：不提交 bounty ----
    def test_16_no_bounty_submission(self) -> None:
        import axiom.brain.canary_execution_preparation as m
        forbidden = {"requests", "httpx", "socket", "urllib", "submit_bounty", "os", "json", "Path"}
        self.assertTrue(forbidden.isdisjoint(set(vars(m).keys())),
                        f"module bounty/fs leaked: {forbidden & set(vars(m).keys())}")
        code_only = _strip_docstrings(inspect.getsource(m))
        self.assertNotIn("submit_bounty(", code_only, "module calls external bounty submission")


if __name__ == "__main__":
    unittest.main()
