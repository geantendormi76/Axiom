# -*- coding: utf-8 -*-
"""
Authorized Canary Configuration 契约（Phase 9-B）。

在真实漏洞赏金执行前建立授权准备层：
RealPromotionExecutionResult → AuthorizedCanaryPreparationBoundary → CanaryAuthorizationReceipt。

本阶段只建立授权准备契约，不进入真实 live canary 执行。

严格限制：
  - 不修改 findings/models.py / gates/* / verifier/* / audit/* / EvidenceBinding / PromotionGate。
  - 不直接创建 Finding；不访问 FindingStore；不 submit bounty；不访问真实目标；不做网络请求。
  - 不复制 HumanAuthorization 逻辑；不新增治理 Boundary。

事实 1（valid execution ACCEPTED + config 齐全 → READY）：boundary.evaluate(valid exec, config) → CANARY_AUTHORIZATION_READY。
事实 2（execution result 缺失 → BLOCK）：boundary.evaluate(None, config) → BLOCK。
事实 3（execution status 非 EXECUTION_ACCEPTED → BLOCK）：boundary.evaluate(非 ACCEPTED, config) → BLOCK。
事实 4（config 缺失 → BLOCK）：boundary.evaluate(valid exec, None) → BLOCK。
事实 5（target_identity 缺失 → BLOCK）：config 缺 target_identity → BLOCK。
事实 6（scope 缺失 → BLOCK）：config 缺 scope → BLOCK。
事实 7（expiration 缺失 → BLOCK）：config 缺 expiration → BLOCK。
事实 8（frozen immutable）：CanaryAuthorizationReceipt 为 frozen dataclass，赋值抛 AttributeError。
事实 9（Controller 不直接 import 本模块）：Controller 不 import canary_authorized_config。
事实 10（RuntimeBoundary 单向依赖）：RuntimeBoundary import 本模块；Controller 不 import。
事实 11（无 filesystem）：本模块不 import os/json/Path；源码无 open(。
事实 12（无 network）：本模块不 import requests/httpx/socket/urllib。
事实 13（不创建 Finding）：本模块不 import findings；源码无 Finding(。
事实 14（不 submit bounty）：本模块不引用 submit_bounty / bounty API。

RED 证明（实现前运行）：
    ModuleNotFoundError: No module named 'axiom.brain.canary_authorized_config'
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


from axiom.brain.canary_authorized_config import (  # noqa: E402
    CANARY_AUTHORIZATION_READY,
    AuthorizedCanaryConfig,
    CanaryAuthorizationReceipt,
    AuthorizedCanaryPreparationBoundary,
)
from axiom.brain.canary_real_promotion_executor import EXECUTION_ACCEPTED  # noqa: E402
from axiom.brain.canary_real_promotion_execution import (  # noqa: E402
    RealPromotionExecutionResult,
)
from axiom.brain.canary_runtime_boundary import CanaryRuntimeBoundary  # noqa: E402
from axiom.brain.canary_controller import CanaryController  # noqa: E402


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------
def _config(**kw) -> AuthorizedCanaryConfig:
    base = dict(
        target_identity="ikuai8.com",
        scope="all",
        expiration="2099-12-31T23:59:59Z",
    )
    base.update(kw)
    return AuthorizedCanaryConfig(**base)


def _execution(**kw) -> RealPromotionExecutionResult:
    base = dict(
        candidate_id="candidate-123",
        execution_status=EXECUTION_ACCEPTED,
        reason="",
    )
    base.update(kw)
    return RealPromotionExecutionResult(**base)


class AuthorizedCanaryPreparationBoundaryContractTests(unittest.TestCase):
    """Authorized Canary Configuration 契约。"""

    # ---- 事实 1：valid execution ACCEPTED + config 齐全 → READY ----
    def test_01_valid_allows_ready(self) -> None:
        boundary = AuthorizedCanaryPreparationBoundary(authorized_canary_config=_config())
        result = boundary.evaluate(_execution())
        self.assertEqual(result.authorization_status, CANARY_AUTHORIZATION_READY)
        self.assertEqual(result.target_identity, "ikuai8.com")
        self.assertEqual(result.scope, "all")
        self.assertIsNotNone(result.expiration)

    # ---- 事实 2：execution result 缺失 → BLOCK ----
    def test_02_missing_execution_blocks(self) -> None:
        boundary = AuthorizedCanaryPreparationBoundary(authorized_canary_config=_config())
        result = boundary.evaluate(None)
        self.assertEqual(result.authorization_status, "BLOCK")

    # ---- 事实 3：execution status 非 EXECUTION_ACCEPTED → BLOCK ----
    def test_03_wrong_execution_status_blocks(self) -> None:
        boundary = AuthorizedCanaryPreparationBoundary(authorized_canary_config=_config())
        result = boundary.evaluate(_execution(execution_status="BLOCK"))
        self.assertEqual(result.authorization_status, "BLOCK")

    # ---- 事实 4：config 缺失 → BLOCK ----
    def test_04_missing_config_blocks(self) -> None:
        boundary = AuthorizedCanaryPreparationBoundary(authorized_canary_config=None)
        result = boundary.evaluate(_execution())
        self.assertEqual(result.authorization_status, "BLOCK")

    # ---- 事实 5：target_identity 缺失 → BLOCK ----
    def test_05_missing_identity_blocks(self) -> None:
        boundary = AuthorizedCanaryPreparationBoundary(
            authorized_canary_config=_config(target_identity=""))
        result = boundary.evaluate(_execution())
        self.assertEqual(result.authorization_status, "BLOCK")

    # ---- 事实 6：scope 缺失 → BLOCK ----
    def test_06_missing_scope_blocks(self) -> None:
        boundary = AuthorizedCanaryPreparationBoundary(
            authorized_canary_config=_config(scope=""))
        result = boundary.evaluate(_execution())
        self.assertEqual(result.authorization_status, "BLOCK")

    # ---- 事实 7：expiration 缺失 → BLOCK ----
    def test_07_missing_expiration_blocks(self) -> None:
        boundary = AuthorizedCanaryPreparationBoundary(
            authorized_canary_config=_config(expiration=""))
        result = boundary.evaluate(_execution())
        self.assertEqual(result.authorization_status, "BLOCK")

    # ---- 事实 8：frozen immutable ----
    def test_08_frozen_immutable(self) -> None:
        boundary = AuthorizedCanaryPreparationBoundary(authorized_canary_config=_config())
        result = boundary.evaluate(_execution())
        with self.assertRaises(AttributeError):
            result.authorization_status = "BLOCK"  # type: ignore[misc]

    # ---- 事实 9：Controller 不直接 import 本模块 ----
    def test_09_controller_no_direct_import(self) -> None:
        import axiom.brain.canary_controller as c
        leaked = {"canary_authorized_config", "AuthorizedCanaryPreparationBoundary",
                  "CanaryAuthorizationReceipt", "AuthorizedCanaryConfig"}
        self.assertTrue(leaked.isdisjoint(set(vars(c).keys())),
                        f"controller has authorized_config import: {leaked & set(vars(c).keys())}")

    # ---- 事实 10：RuntimeBoundary 单向依赖 ----
    def test_10_runtime_boundary_one_way_dependency(self) -> None:
        import axiom.brain.canary_runtime_boundary as rb
        import axiom.brain.canary_controller as c
        self.assertIn("AuthorizedCanaryPreparationBoundary", set(vars(rb).keys()),
                      "runtime boundary must import the authorized config boundary (one-way)")
        self.assertNotIn("canary_authorized_config", set(vars(c).keys()),
                      "controller must NOT import the authorized config module")

    def test_11_runtime_boundary_delegates(self) -> None:
        boundary = CanaryRuntimeBoundary(
            authorized_canary_boundary=AuthorizedCanaryPreparationBoundary(authorized_canary_config=_config()))
        result = boundary.prepare_authorized_canary(_execution())
        self.assertEqual(result.authorization_status, CANARY_AUTHORIZATION_READY)

    def test_12_runtime_boundary_no_boundary_blocks(self) -> None:
        boundary = CanaryRuntimeBoundary()
        result = boundary.prepare_authorized_canary(_execution())
        self.assertEqual(result.authorization_status, "BLOCK")

    # ---- 事实 11：无 filesystem ----
    def test_13_no_filesystem(self) -> None:
        import axiom.brain.canary_authorized_config as m
        for mod in ("os", "json", "Path"):
            self.assertNotIn(mod, set(vars(m).keys()), f"module imports {mod} (filesystem)")
        code_only = _strip_docstrings(inspect.getsource(m))
        self.assertNotIn("open(", code_only, "module reads a file")
        self.assertNotIn("authorized_canary.json", code_only,
                         "module references configs/local/authorized_canary.json in code")

    # ---- 事实 12：无 network ----
    def test_14_no_network(self) -> None:
        import axiom.brain.canary_authorized_config as m
        forbidden = {"requests", "httpx", "socket", "urllib"}
        self.assertTrue(forbidden.isdisjoint(set(vars(m).keys())),
                        f"module network leaked: {forbidden & set(vars(m).keys())}")

    # ---- 事实 13：不创建 Finding ----
    def test_15_no_finding_creation(self) -> None:
        import axiom.brain.canary_authorized_config as m
        self.assertNotIn("findings", set(vars(m).keys()), "module imports findings")
        code_only = _strip_docstrings(inspect.getsource(m))
        self.assertNotIn("Finding(", code_only, "module creates Finding() directly")

    # ---- 事实 14：不 submit bounty ----
    def test_16_no_bounty_submission(self) -> None:
        import axiom.brain.canary_authorized_config as m
        forbidden = {"requests", "httpx", "socket", "urllib", "submit_bounty", "os", "json", "Path"}
        self.assertTrue(forbidden.isdisjoint(set(vars(m).keys())),
                        f"module bounty/fs leaked: {forbidden & set(vars(m).keys())}")
        code_only = _strip_docstrings(inspect.getsource(m))
        self.assertNotIn("submit_bounty(", code_only, "module calls external bounty submission")


if __name__ == "__main__":
    unittest.main()
