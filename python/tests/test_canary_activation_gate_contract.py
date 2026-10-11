# -*- coding: utf-8 -*-
"""
Live Canary Activation Readiness Gate 契约（AT56-65）。

对齐 Phase 6 AT56-65：CanaryActivationGate + ActivationDecision（只建立 activation decision
boundary；禁止进入真实 Canary 执行）。

依赖方向（单向，禁止 Controller 直接调用 ActivationGate）：
    Controller -> RuntimeBoundary -> CanaryActivationGate

事实 1（完整条件 -> ALLOW）：gate.activate(allow_auth, evidence_binding, contract) ->
    ActivationDecision(status="ALLOW")。
事实 2（缺授权 -> BLOCK）：gate.activate(None, evidence_binding, contract) -> BLOCK。
事实 3（缺 evidence -> BLOCK）：gate.activate(allow_auth, None, contract) -> BLOCK。
事实 4（缺 execution contract -> BLOCK）：gate.activate(allow_auth, evidence_binding, None) -> BLOCK。
事实 5（authorization != ALLOW -> BLOCK）：gate.activate(rejected_auth, evidence_binding, contract) ->
    BLOCK。
事实 6（无 gate wired -> BLOCK）：RuntimeBoundary.evaluate_activation -> BLOCK。
事实 7（decision immutable）：ActivationDecision 为 frozen dataclass，赋值抛 AttributeError。
事实 8（controller 不直接 import gate 模块）：Controller 不 import canary_activation_gate 模块。
事实 9（无 network imports）：activation 模块命名空间干净（无 requests/httpx/socket/urllib）。
事实 10（无 runner 调用）：activation 模块不 import run_targeted_audit / socket / requests。
事实 11（无 filesystem authorization loading）：activation 模块不 import os/json/Path，
    不读取 configs/local/authorized_canary.json。
事实 12（无 external submission）：activation 模块不引用外部提交平台（无 submit_bounty/requests）。

禁止：实现真实 Runner / 进入真实 Canary 执行 / 触网 / 创建真实 execution / 提交 bounty /
读取 configs/local/authorized_canary.json / 修改 reporting / PromotionGate / IndependentVerifier /
findings/models.py / audit/* / execution adapter。

RED 证明（实现前运行）：
    ModuleNotFoundError: No module named 'axiom.brain.canary_activation_gate'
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

from axiom.brain.canary_activation_gate import (  # noqa: E402
    ActivationDecision,
    CanaryActivationGate,
)
from axiom.brain.canary_runtime_boundary import CanaryRuntimeBoundary  # noqa: E402
from axiom.brain.canary_controller import CanaryController  # noqa: E402


# ---------------------------------------------------------------------------
# Fixtures（占位引用，非真实对象）
# ---------------------------------------------------------------------------
@dataclass(frozen=True)
class _AuthDecision:
    """占位授权裁决（仅承载 status / authorized_by）。"""

    status: str = "ALLOW"
    authorized_by: str = "human-auditor"


@dataclass(frozen=True)
class _EvidenceBinding:
    """占位证据绑定（仅承载 evidence_anchor / created_from_final_package）。"""

    evidence_anchor: str = "anchor-123"
    created_from_final_package: str = "final-pkg-123"
    status: str = "ALLOW"


@dataclass(frozen=True)
class _Contract:
    """占位执行契约（仅承载 contract_id / status）。"""

    contract_id: str = "contract-123"
    status: str = "CONTRACT_READY"


class ActivationGateContractTests(unittest.TestCase):
    """Live Canary Activation Readiness Gate 契约。"""

    def setUp(self) -> None:
        self.gate = CanaryActivationGate()

    # ---- 事实 1：完整条件 -> ALLOW ----
    def test_01_full_conditions_allows(self) -> None:
        decision = self.gate.activate(
            _AuthDecision(), _EvidenceBinding(), _Contract(),
        )
        self.assertEqual(decision.status, "ALLOW")
        self.assertEqual(decision.authorization_ref, "human-auditor")
        self.assertEqual(decision.evidence_binding_id, "anchor-123")

    # ---- 事实 2：缺授权 -> BLOCK ----
    def test_02_missing_authorization_blocks(self) -> None:
        decision = self.gate.activate(None, _EvidenceBinding(), _Contract())
        self.assertEqual(decision.status, "BLOCK")

    # ---- 事实 3：缺 evidence -> BLOCK ----
    def test_03_missing_evidence_blocks(self) -> None:
        decision = self.gate.activate(_AuthDecision(), None, _Contract())
        self.assertEqual(decision.status, "BLOCK")

    # ---- 事实 4：缺 execution contract -> BLOCK ----
    def test_04_missing_contract_blocks(self) -> None:
        decision = self.gate.activate(_AuthDecision(), _EvidenceBinding(), None)
        self.assertEqual(decision.status, "BLOCK")

    # ---- 事实 5：authorization != ALLOW -> BLOCK ----
    def test_05_authorization_not_allowed_blocks(self) -> None:
        decision = self.gate.activate(_AuthDecision(status="BLOCK"), _EvidenceBinding(), _Contract())
        self.assertEqual(decision.status, "BLOCK")

    # ---- 事实 6：无 gate wired -> BLOCK ----
    def test_06_no_gate_wired_blocks(self) -> None:
        boundary = CanaryRuntimeBoundary()
        decision = boundary.evaluate_activation(_AuthDecision(), _EvidenceBinding(), _Contract())
        self.assertEqual(decision.status, "BLOCK")

    def test_07_gate_wired_allows(self) -> None:
        boundary = CanaryRuntimeBoundary(activation_gate=CanaryActivationGate())
        decision = boundary.evaluate_activation(_AuthDecision(), _EvidenceBinding(), _Contract())
        self.assertEqual(decision.status, "ALLOW")

    # ---- 事实 7：decision immutable ----
    def test_08_decision_immutable(self) -> None:
        decision = self.gate.activate(_AuthDecision(), _EvidenceBinding(), _Contract())
        with self.assertRaises(AttributeError):
            decision.status = "BLOCK"  # type: ignore[misc]

    # ---- 事实 8：controller 不直接 import gate 模块 ----
    def test_09_controller_no_direct_import(self) -> None:
        import axiom.brain.canary_controller as c
        leaked = {"canary_activation_gate", "CanaryActivationGate", "ActivationDecision"}
        self.assertTrue(leaked.isdisjoint(set(vars(c).keys())),
                        f"controller leaks activation gate: {leaked & set(vars(c).keys())}")

    def test_10_controller_evaluate_delegates(self) -> None:
        controller = CanaryController()
        controller._runtime_boundary = CanaryRuntimeBoundary(activation_gate=CanaryActivationGate())
        decision = controller.evaluate_activation(_AuthDecision(), _EvidenceBinding(), _Contract())
        self.assertEqual(decision.status, "ALLOW")

    # ---- 事实 9：无 network imports ----
    def test_11_no_network_imports(self) -> None:
        import axiom.brain.canary_activation_gate as a
        forbidden = {"requests", "httpx", "socket", "urllib"}
        self.assertTrue(forbidden.isdisjoint(set(vars(a).keys())),
                        f"activation network leaked: {forbidden & set(vars(a).keys())}")

    # ---- 事实 10：无 runner 调用 ----
    def test_12_no_runner_calls(self) -> None:
        import axiom.brain.canary_activation_gate as a
        self.assertNotIn("run_targeted_audit", set(vars(a).keys()),
                         "activation module imports the Execution Runner")
        self.assertNotIn("prepare_execution", set(vars(a).keys()),
                         "activation module calls prepare_execution")

    # ---- 事实 11：无 filesystem authorization loading ----
    def test_13_no_filesystem_authorization(self) -> None:
        import axiom.brain.canary_activation_gate as a
        for mod in ("os", "json", "Path"):
            self.assertNotIn(mod, set(vars(a).keys()),
                             f"activation module imports {mod} (filesystem access)")
        import inspect
        source = inspect.getsource(a)
        code_only = "\n".join(source.split('"""')[2:])
        self.assertNotIn("open(", code_only, "activation module opens a file")
        self.assertNotIn("authorized_canary.json", code_only,
                         "activation module references configs/local/authorized_canary.json in code")

    # ---- 事实 12：无 external submission ----
    def test_14_no_external_submission(self) -> None:
        import axiom.brain.canary_activation_gate as a
        forbidden = {"requests", "httpx", "socket", "submit_bounty"}
        leaked = forbidden & set(vars(a).keys())
        self.assertTrue(not leaked, f"activation module has external submission: {leaked}")
        import inspect
        source = inspect.getsource(a)
        code_only = "\n".join(source.split('"""')[2:])
        self.assertNotIn("submit_bounty(", code_only, "activation module calls external submission")


if __name__ == "__main__":
    unittest.main()
