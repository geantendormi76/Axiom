# -*- coding: utf-8 -*-
"""
Human Authorization Boundary 契约（AT51-55）。

对齐 Phase 6 AT51-55：SubmissionAuthorizationGate + AuthorizationDecision（Human Authorization
Boundary）。不实现真实 bounty submission。

依赖方向（单向，禁止 Controller 直接调用 AuthorizationGate）：
    Controller -> RuntimeBoundary -> SubmissionAuthorizationGate

事实 1（approved authorization -> ALLOW）：gate.authorize(ref, approved_record) ->
    AuthorizationDecision(status="ALLOW", authorized=True)。
事实 2（missing authorization -> BLOCK）：gate.authorize(ref, None) -> BLOCK。
事实 3（rejected authorization -> BLOCK）：gate.authorize(ref, rejected_record) -> BLOCK。
事实 4（missing submission package ref -> BLOCK）：gate.authorize(None, approved_record) -> BLOCK。
事实 5（无 gate wired -> BLOCK）：RuntimeBoundary.authorize_submission -> BLOCK。
事实 6（decision immutable）：AuthorizationDecision 为 frozen dataclass，赋值抛 AttributeError。
事实 7（controller 不直接 import authorization module）：Controller 不 import
    canary_submission_authorization 模块。
事实 8（no network imports）：authorization 模块命名空间干净（无 requests/httpx/socket/urllib）。
事实 9（no filesystem authorization loading）：authorization 模块不 import os/json/Path，
    不读取 configs/local/authorized_canary.json。
事实 10（no external submission）：authorization 模块不 import requests/httpx/socket，
    不引用外部提交平台。

禁止：实现真实提交 / 读取 configs/local/authorized_canary.json / 自动提交外部平台 /
自动生成授权（非 APPROVED -> BLOCK）/ 修改 reporting / PromotionGate / IndependentVerifier /
findings/models.py / 触网。

RED 证明（实现前运行）：
    ModuleNotFoundError: No module named 'axiom.brain.canary_submission_authorization'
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

from axiom.brain.canary_submission_authorization import (  # noqa: E402
    APPROVED,
    AuthorizationDecision,
    SubmissionAuthorizationGate,
)
from axiom.brain.canary_runtime_boundary import CanaryRuntimeBoundary  # noqa: E402
from axiom.brain.canary_controller import CanaryController  # noqa: E402


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------
@dataclass(frozen=True)
class _SubmissionPackageRef:
    """占位 submission package ref（仅承载引用语义，非真实提交）。"""

    submission_id: str = "sub-123"
    target_scope: str = "ikuai8.com"


@dataclass(frozen=True)
class _HumanAuthorization:
    """human authorization record（携带 status / authorized_by / authorized_at）。"""

    status: str = APPROVED
    authorized_by: str = "human-auditor"
    authorized_at: str = "2026-01-01T00:00:00Z"
    reason: str = "human-approved audit record"


def _approved_record(**kw) -> _HumanAuthorization:
    base = dict(status=APPROVED, authorized_by="human-auditor",
                authorized_at="2026-01-01T00:00:00Z", reason="human-approved")
    base.update(kw)
    return _HumanAuthorization(**base)


def _rejected_record(**kw) -> _HumanAuthorization:
    base = dict(status="REJECTED", authorized_by="human-auditor",
                authorized_at="2026-01-01T00:00:00Z", reason="human-rejected")
    base.update(kw)
    return _HumanAuthorization(**base)


class SubmissionAuthorizationContractTests(unittest.TestCase):
    """Human Authorization Boundary 契约。"""

    def setUp(self) -> None:
        self.gate = SubmissionAuthorizationGate()

    # ---- 事实 1：approved authorization -> ALLOW ----
    def test_01_approved_allows(self) -> None:
        decision = self.gate.authorize(_SubmissionPackageRef(), _approved_record())
        self.assertEqual(decision.status, "ALLOW")
        self.assertTrue(decision.authorized)
        self.assertEqual(decision.authorized_by, "human-auditor")

    # ---- 事实 2：missing authorization -> BLOCK ----
    def test_02_missing_authorization_blocks(self) -> None:
        decision = self.gate.authorize(_SubmissionPackageRef(), None)
        self.assertEqual(decision.status, "BLOCK")
        self.assertFalse(decision.authorized)

    # ---- 事实 3：rejected authorization -> BLOCK ----
    def test_03_rejected_authorization_blocks(self) -> None:
        decision = self.gate.authorize(_SubmissionPackageRef(), _rejected_record())
        self.assertEqual(decision.status, "BLOCK")
        self.assertFalse(decision.authorized)

    # ---- 事实 4：missing submission package ref -> BLOCK ----
    def test_04_missing_submission_ref_blocks(self) -> None:
        decision = self.gate.authorize(None, _approved_record())
        self.assertEqual(decision.status, "BLOCK")
        self.assertFalse(decision.authorized)

    # ---- 事实 5：无 gate wired -> BLOCK ----
    def test_05_no_gate_wired_blocks(self) -> None:
        boundary = CanaryRuntimeBoundary()
        decision = boundary.authorize_submission(_SubmissionPackageRef(), _approved_record())
        self.assertEqual(decision.status, "BLOCK")

    def test_06_gate_wired_allows(self) -> None:
        boundary = CanaryRuntimeBoundary(submission_gate=SubmissionAuthorizationGate())
        decision = boundary.authorize_submission(_SubmissionPackageRef(), _approved_record())
        self.assertEqual(decision.status, "ALLOW")

    # ---- 事实 6：decision immutable ----
    def test_06_decision_immutable(self) -> None:
        decision = self.gate.authorize(_SubmissionPackageRef(), _approved_record())
        with self.assertRaises(AttributeError):
            decision.authorized = False  # type: ignore[misc]

    # ---- 事实 7：controller 不直接 import authorization module ----
    def test_07_controller_no_direct_import(self) -> None:
        import axiom.brain.canary_controller as c
        leaked = {"canary_submission_authorization", "SubmissionAuthorizationGate",
                  "AuthorizationDecision", "APPROVED"}
        self.assertTrue(leaked.isdisjoint(set(vars(c).keys())),
                        f"controller leaks authorization: {leaked & set(vars(c).keys())}")

    def test_08_controller_authorize_delegates(self) -> None:
        controller = CanaryController()
        controller._runtime_boundary = CanaryRuntimeBoundary(
            submission_gate=SubmissionAuthorizationGate(),
        )
        decision = controller.authorize_submission(_SubmissionPackageRef(), _approved_record())
        self.assertEqual(decision.status, "ALLOW")

    # ---- 事实 8：no network imports ----
    def test_09_no_network_imports(self) -> None:
        import axiom.brain.canary_submission_authorization as a
        forbidden = {"requests", "httpx", "socket", "urllib"}
        self.assertTrue(forbidden.isdisjoint(set(vars(a).keys())),
                        f"authorization network leaked: {forbidden & set(vars(a).keys())}")

    # ---- 事实 9：no filesystem authorization loading ----
    def test_10_no_filesystem_authorization(self) -> None:
        import axiom.brain.canary_submission_authorization as a
        for mod in ("os", "json", "Path"):
            self.assertNotIn(mod, set(vars(a).keys()),
                             f"authorization module imports {mod} (filesystem access)")
        # 不得实际打开/读取授权文件（docstring 提及「禁止读取」不算；只检查代码）。
        import inspect
        source = inspect.getsource(a)
        code_only = "\n".join(source.split('"""')[2:])
        self.assertNotIn("open(", code_only, "authorization module opens a file")
        self.assertNotIn("json.load", code_only, "authorization module loads JSON from disk")
        self.assertNotIn("authorized_canary.json", code_only,
                         "authorization module references configs/local/authorized_canary.json in code")

    # ---- 事实 10：no external submission ----
    def test_11_no_external_submission(self) -> None:
        import axiom.brain.canary_submission_authorization as a
        forbidden = {"requests", "httpx", "socket", "submit_bounty"}
        leaked = forbidden & set(vars(a).keys())
        self.assertTrue(not leaked, f"authorization module has external submission: {leaked}")
        import inspect
        source = inspect.getsource(a)
        code_only = "\n".join(source.split('"""')[2:])
        self.assertNotIn("submit_bounty(", code_only, "authorization module calls external submission")
        self.assertNotIn("requests.", code_only, "authorization module uses requests")
        self.assertNotIn("socket.", code_only, "authorization module uses socket")


if __name__ == "__main__":
    unittest.main()
