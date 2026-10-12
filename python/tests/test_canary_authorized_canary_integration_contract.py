# -*- coding: utf-8 -*-
"""
Canary Authorized Canary Integration 契约（Phase 11-E = Canary Authorized Canary Preparation Contract）。

复用已有 AuthorizedCanaryPreparationBoundary：
RealPromotionExecutionReceipt → CanaryAuthorizationRequest → CanaryAuthorizationReceipt。

原则：
  - 复用已有 AuthorizedCanaryPreparationBoundary（不新建 authorization engine / 不新建 receipt generator / 不新建 approval system）。
  - authorization 只是授权准备合同（CanaryAuthorizationReceipt），不是 Real Live Canary Execution。

目标链：
  RealPromotionExecutionReceipt → CanaryAuthorizationRequest → CanaryAuthorizationReceipt。

禁止：新建 authorization engine / 新建 receipt generator / 新建 approval system / 绕过 AuthorizedCanaryPreparationBoundary /
进入 Real Live Canary Execution / PromotionGate.promote() / IndependentVerifier.verify() / BountySubmissionPackage / live target。

禁止：requests/httpx/socket/urllib / filesystem / Finding() / FindingStore / submit_bounty /
PromotionGate / IndependentVerifier / authorized_canary.json。

依赖方向（单向，禁止 Controller 直接 import canary_authorized_canary_integration）：
    Controller → RuntimeBoundary → CanaryAuthorizedCanaryAdapter → AuthorizedCanaryPreparationBoundary

事实 1（valid receipt → AUTHORIZATION_READY）：adapter.prepare_authorization(valid request) → AUTHORIZATION_READY。
事实 2（request missing → BLOCK）：adapter.prepare_authorization(None) → BLOCK。
事实 3（receipt missing → BLOCK）：adapter.prepare_authorization(receipt=None request) → BLOCK。
事实 4（receipt invalid → BLOCK）：adapter.prepare_authorization(invalid execution_status) → BLOCK。
事实 5（authorization boundary unavailable → BLOCK）：adapter 未配 AuthorizedCanaryPreparationBoundary → BLOCK。
事实 6（frozen immutable）：CanaryAuthorizedCanaryResult 为 frozen dataclass，赋值抛 AttributeError。
事实 7（Controller 不直接 import canary_authorized_canary_integration）：Controller 不 import 本模块。
事实 8（RuntimeBoundary 单向依赖）：RuntimeBoundary import 本模块；Controller 不 import。
事实 9（RuntimeBoundary 委托）：RuntimeBoundary.prepare_canary_authorized_canary 委托 prepare_authorization。
事实 10（RuntimeBoundary 未接线 → BLOCK）：RuntimeBoundary 未配 adapter → BLOCK。
事实 11（无 network）：本模块不 import requests/httpx/socket/urllib。
事实 12（无 filesystem）：本模块不 import os/json/Path；源码无 open(。
事实 13（不创建 Finding）：本模块不 import findings；源码无 Finding(。
事实 14（不访问 FindingStore）：本模块不引用 FindingStore。
事实 15（不调用 PromotionGate.promote()）：本模块不 import PromotionGate；源码无 .promote(。
事实 16（不调用 IndependentVerifier.verify()）：本模块不 import IndependentVerifier；源码无 .verify(。

RED 证明（实现前运行）：
    ModuleNotFoundError: No module named 'axiom.brain.canary_authorized_canary_integration'
"""

import os
import re
import sys
import inspect
import unittest
from typing import Any

_CORE_SRC = os.path.join(
    os.path.dirname(os.path.abspath(__file__)), "..", "..", "packages", "core", "src",
)
if _CORE_SRC not in sys.path:
    sys.path.insert(0, _CORE_SRC)


def _strip_docstrings(source: str) -> str:
    """移除所有 triple-quote 字符串（docstring），仅保留代码文本避免 docstring 假阳性。"""
    return re.sub(r'""".*?"""', '', source, flags=re.S)


from axiom.brain.canary_authorized_canary_integration import (  # noqa: E402
    AUTHORIZATION_READY,
    AUTHORIZATION_BLOCKED,
    CanaryAuthorizedCanaryAdapter,
    CanaryAuthorizedCanaryResult,
)
from axiom.brain.canary_real_promotion_executor import RealPromotionExecutionReceipt  # noqa: E402
from axiom.brain.canary_authorized_config import (  # noqa: E402
    AuthorizedCanaryConfig,
    AuthorizedCanaryPreparationBoundary,
)
from axiom.brain.canary_runtime_boundary import CanaryRuntimeBoundary  # noqa: E402
from axiom.brain.canary_controller import CanaryController  # noqa: E402


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------
def _receipt(execution_status: str = "EXECUTION_ACCEPTED") -> Any:
    return RealPromotionExecutionReceipt(
        candidate_id="cand-123",
        execution_status=execution_status,
        finding=None,
        reason="",
    )


def _request(real_promotion_execution_receipt: Any) -> Any:
    from axiom.brain.canary_authorized_canary_integration import CanaryAuthorizedCanaryRequest
    return CanaryAuthorizedCanaryRequest(real_promotion_execution_receipt=real_promotion_execution_receipt)


class CanaryAuthorizedCanaryAdapterContractTests(unittest.TestCase):
    """Canary Authorized Canary Integration 契约。"""

    def setUp(self) -> None:
        # 复用已有 AuthorizedCanaryPreparationBoundary（注入有效 config）。
        config = AuthorizedCanaryConfig(
            target_identity="https://example.com",
            scope="https://example.com/*",
            expiration="2030-01-01T00:00:00Z",
        )
        self.authz_boundary = AuthorizedCanaryPreparationBoundary(authorized_canary_config=config)

    # ---- 事实 1：valid receipt → AUTHORIZATION_READY ----
    def test_01_valid_allows_ready(self) -> None:
        adapter = CanaryAuthorizedCanaryAdapter(authorized_canary_preparation_boundary=self.authz_boundary)
        result = adapter.prepare_authorization(_request(_receipt()))
        self.assertEqual(result.authorization_status, AUTHORIZATION_READY)
        self.assertIsNotNone(result.canary_authorization_receipt)

    # ---- 事实 2：request missing → BLOCK ----
    def test_02_missing_request_blocks(self) -> None:
        adapter = CanaryAuthorizedCanaryAdapter(authorized_canary_preparation_boundary=self.authz_boundary)
        result = adapter.prepare_authorization(None)
        self.assertEqual(result.authorization_status, AUTHORIZATION_BLOCKED)

    # ---- 事实 3：receipt missing → BLOCK ----
    def test_03_missing_receipt_blocks(self) -> None:
        adapter = CanaryAuthorizedCanaryAdapter(authorized_canary_preparation_boundary=self.authz_boundary)
        result = adapter.prepare_authorization(_request(real_promotion_execution_receipt=None))
        self.assertEqual(result.authorization_status, AUTHORIZATION_BLOCKED)

    # ---- 事实 4：receipt invalid → BLOCK ----
    def test_04_invalid_receipt_blocks(self) -> None:
        adapter = CanaryAuthorizedCanaryAdapter(authorized_canary_preparation_boundary=self.authz_boundary)
        result = adapter.prepare_authorization(_request(_receipt(execution_status="EXECUTION_BLOCKED")))
        self.assertEqual(result.authorization_status, AUTHORIZATION_BLOCKED)

    # ---- 事实 5：authorization boundary unavailable → BLOCK ----
    def test_05_boundary_unavailable_blocks(self) -> None:
        adapter = CanaryAuthorizedCanaryAdapter(authorized_canary_preparation_boundary=None)
        result = adapter.prepare_authorization(_request(_receipt()))
        self.assertEqual(result.authorization_status, AUTHORIZATION_BLOCKED)

    # ---- 事实 6：frozen immutable ----
    def test_06_frozen_immutable(self) -> None:
        adapter = CanaryAuthorizedCanaryAdapter(authorized_canary_preparation_boundary=self.authz_boundary)
        result = adapter.prepare_authorization(_request(_receipt()))
        with self.assertRaises(AttributeError):
            result.authorization_status = "BLOCK"  # type: ignore[misc]

    # ---- 事实 7：Controller 不直接 import canary_authorized_canary_integration ----
    def test_07_controller_no_direct_import(self) -> None:
        import axiom.brain.canary_controller as c
        leaked = {"canary_authorized_canary_integration", "CanaryAuthorizedCanaryAdapter",
                  "CanaryAuthorizedCanaryResult", "CanaryAuthorizedCanaryRequest"}
        self.assertTrue(leaked.isdisjoint(set(vars(c).keys())),
                        f"controller has canary_authorized_canary_integration import: {leaked & set(vars(c).keys())}")

    # ---- 事实 8：RuntimeBoundary 单向依赖 ----
    def test_08_runtime_boundary_one_way_dependency(self) -> None:
        import axiom.brain.canary_runtime_boundary as rb
        import axiom.brain.canary_controller as c
        self.assertIn("CanaryAuthorizedCanaryAdapter", set(vars(rb).keys()),
                      "runtime boundary must import canary_authorized_canary_integration (one-way)")
        self.assertNotIn("canary_authorized_canary_integration", set(vars(c).keys()),
                      "controller must NOT import canary_authorized_canary_integration")

    # ---- 事实 9：RuntimeBoundary 委托 ----
    def test_09_runtime_boundary_delegates(self) -> None:
        boundary = CanaryRuntimeBoundary(
            canary_authorized_canary_adapter=CanaryAuthorizedCanaryAdapter(authorized_canary_preparation_boundary=self.authz_boundary))
        result = boundary.prepare_canary_authorized_canary(_request(_receipt()))
        self.assertEqual(result.authorization_status, AUTHORIZATION_READY)

    # ---- 事实 10：RuntimeBoundary 未接线 → BLOCK ----
    def test_10_runtime_boundary_unwired_blocks(self) -> None:
        boundary = CanaryRuntimeBoundary()
        result = boundary.prepare_canary_authorized_canary(_request(_receipt()))
        self.assertEqual(result.authorization_status, AUTHORIZATION_BLOCKED)

    # ---- 事实 11：无 network ----
    def test_11_no_network(self) -> None:
        import axiom.brain.canary_authorized_canary_integration as m
        forbidden = {"requests", "httpx", "socket", "urllib"}
        self.assertTrue(forbidden.isdisjoint(set(vars(m).keys())),
                        f"module network leaked: {forbidden & set(vars(m).keys())}")

    # ---- 事实 12：无 filesystem ----
    def test_12_no_filesystem(self) -> None:
        import axiom.brain.canary_authorized_canary_integration as m
        for mod in ("os", "json", "Path"):
            self.assertNotIn(mod, set(vars(m).keys()), f"module imports {mod} (filesystem)")
        code_only = _strip_docstrings(inspect.getsource(m))
        self.assertNotIn("open(", code_only, "module reads a file")
        self.assertNotIn("authorized_canary.json", code_only,
                         "module references configs/local/authorized_canary.json in code")

    # ---- 事实 13：不创建 Finding ----
    def test_13_no_finding(self) -> None:
        import axiom.brain.canary_authorized_canary_integration as m
        self.assertNotIn("findings", set(vars(m).keys()), "module imports findings")
        code_only = _strip_docstrings(inspect.getsource(m))
        self.assertNotIn("Finding(", code_only, "module creates Finding() directly")
        self.assertNotIn("FindingStore", code_only, "module references FindingStore")

    # ---- 事实 14：不访问 FindingStore ----
    def test_14_no_finding_store(self) -> None:
        import axiom.brain.canary_authorized_canary_integration as m
        code_only = _strip_docstrings(inspect.getsource(m))
        self.assertNotIn("FindingStore", code_only, "module accesses FindingStore")
        self.assertNotIn("Finding(", code_only, "module creates Finding() directly")

    # ---- 事实 15：不调用 PromotionGate.promote() ----
    def test_15_no_promotion_gate(self) -> None:
        import axiom.brain.canary_authorized_canary_integration as m
        self.assertNotIn("PromotionGate", set(vars(m).keys()), "module imports PromotionGate")
        code_only = _strip_docstrings(inspect.getsource(m))
        self.assertNotIn(".promote(", code_only, "module calls PromotionGate.promote()")

    # ---- 事实 16：不调用 IndependentVerifier.verify() ----
    def test_16_no_independent_verifier(self) -> None:
        import axiom.brain.canary_authorized_canary_integration as m
        self.assertNotIn("IndependentVerifier", set(vars(m).keys()), "module imports IndependentVerifier")
        code_only = _strip_docstrings(inspect.getsource(m))
        self.assertNotIn(".verify(", code_only, "module calls IndependentVerifier.verify()")


if __name__ == "__main__":
    unittest.main()
