# -*- coding: utf-8 -*-
"""
Controlled Execution Capability Boundary 契约（Phase 7, AT66-75）。

对齐 Phase 7 AT66-75：ControlledExecutionGate + ExecutionPolicy + ControlledExecutionRequest +
ControlledExecutionDecision（只建立 Runner 接口契约；禁止实现真实 Runner / 禁止网络 / 禁止真实目标）。

依赖方向（单向，禁止 Controller 直接调用 ControlledExecutionGate）：
    Controller -> RuntimeBoundary -> ControlledExecutionGate

事实 1（完整 policy -> ALLOW）：gate.evaluate(完整 request) -> ControlledExecutionDecision(status="ALLOW")。
事实 2（缺 activation -> BLOCK）：request.activation_decision=None -> BLOCK。
事实 3（activation BLOCK -> BLOCK）：request.activation_decision.status="BLOCK" -> BLOCK。
事实 4（scope mismatch -> BLOCK）：policy.target_scope != contract.target_scope -> BLOCK。
事实 5（method mismatch -> BLOCK）：policy.allowed_methods 未覆盖 contract.approved_methods -> BLOCK。
事实 6（无 gate wired -> BLOCK）：RuntimeBoundary.evaluate_execution_policy -> BLOCK。
事实 7（decision immutable）：ControlledExecutionDecision 为 frozen dataclass，赋值抛 AttributeError。
事实 8（controller 不直接 import gate 模块）：Controller 不 import canary_controlled_execution 模块。
事实 9（无 network imports）：controlled_execution 模块命名空间干净（无 requests/httpx/socket/urllib）。
事实 10（无 runner 调用）：controlled_execution 模块不 import run_targeted_audit；不调用
    prepare_execution/execute/run。
事实 11（无 filesystem authorization loading）：controlled_execution 模块不 import os/json/Path，
    不读取 configs/local/authorized_canary.json。
事实 12（无 evidence 修改 / 无执行结果生成）：controlled_execution 模块不 import evidence binding/
    finalizer；不生成 execution result（仅裁决）。

禁止：实现真实 Runner / run()/execute() / requests/httpx / target access / bounty submission /
读取 configs/local/authorized_canary.json / 修改 reporting / PromotionGate / IndependentVerifier /
findings/models.py / audit/* / execution adapter / 修改 evidence。

RED 证明（实现前运行）：
    ModuleNotFoundError: No module named 'axiom.brain.canary_controlled_execution'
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

from axiom.brain.canary_controlled_execution import (  # noqa: E402
    ControlledExecutionDecision,
    ControlledExecutionGate,
    ControlledExecutionRequest,
    ExecutionPolicy,
)
from axiom.brain.canary_runtime_boundary import CanaryRuntimeBoundary  # noqa: E402
from axiom.brain.canary_controller import CanaryController  # noqa: E402


# ---------------------------------------------------------------------------
# Fixtures（占位引用，非真实对象）
# ---------------------------------------------------------------------------
@dataclass(frozen=True)
class _ActivationDecision:
    """占位激活裁决（仅承载 status）。"""

    status: str = "ALLOW"


@dataclass(frozen=True)
class _ContractRef:
    """占位执行契约（仅承载 contract_id / target_scope / approved_methods）。"""

    contract_id: str = "contract-123"
    target_scope: str = "ikuai8.com"
    approved_methods: tuple = ("GET", "HEAD")


@dataclass(frozen=True)
class _Policy:
    """占位执行策略（仅承载 allowed_methods / target_scope / max_actions / authorization_ref / activation_ref）。"""

    allowed_methods: tuple = ("GET", "HEAD")
    target_scope: str = "ikuai8.com"
    max_actions: int = 100
    authorization_ref: str = "auth-123"
    activation_ref: str = "activation-123"


def _request(**kw) -> ControlledExecutionRequest:
    base = dict(
        execution_contract_ref=_ContractRef(),
        activation_decision=_ActivationDecision(),
        policy=_Policy(),
    )
    base.update(kw)
    return ControlledExecutionRequest(**base)


class ControlledExecutionContractTests(unittest.TestCase):
    """Controlled Execution Capability Boundary 契约。"""

    def setUp(self) -> None:
        self.gate = ControlledExecutionGate()

    # ---- 事实 1：完整 policy -> ALLOW ----
    def test_01_full_policy_allows(self) -> None:
        decision = self.gate.evaluate(_request())
        self.assertEqual(decision.status, "ALLOW")
        self.assertEqual(decision.authorization_ref, "auth-123")
        self.assertEqual(decision.target_scope, "ikuai8.com")

    # ---- 事实 2：缺 activation -> BLOCK ----
    def test_02_missing_activation_blocks(self) -> None:
        decision = self.gate.evaluate(_request(activation_decision=None))
        self.assertEqual(decision.status, "BLOCK")

    # ---- 事实 3：activation BLOCK -> BLOCK ----
    def test_03_activation_blocked_blocks(self) -> None:
        decision = self.gate.evaluate(_request(activation_decision=_ActivationDecision(status="BLOCK")))
        self.assertEqual(decision.status, "BLOCK")

    # ---- 事实 4：scope mismatch -> BLOCK ----
    def test_04_scope_mismatch_blocks(self) -> None:
        policy = _Policy(target_scope="other.com")
        decision = self.gate.evaluate(_request(policy=policy))
        self.assertEqual(decision.status, "BLOCK")

    # ---- 事实 5：method mismatch -> BLOCK ----
    def test_05_method_mismatch_blocks(self) -> None:
        policy = _Policy(allowed_methods=("GET",))  # 未覆盖 contract 的 HEAD
        decision = self.gate.evaluate(_request(policy=policy))
        self.assertEqual(decision.status, "BLOCK")

    # ---- 事实 6：无 gate wired -> BLOCK ----
    def test_06_no_gate_wired_blocks(self) -> None:
        boundary = CanaryRuntimeBoundary()
        decision = boundary.evaluate_execution_policy(_request())
        self.assertEqual(decision.status, "BLOCK")

    def test_07_gate_wired_allows(self) -> None:
        boundary = CanaryRuntimeBoundary(controlled_execution_gate=ControlledExecutionGate())
        decision = boundary.evaluate_execution_policy(_request())
        self.assertEqual(decision.status, "ALLOW")

    # ---- 事实 7：decision immutable ----
    def test_08_decision_immutable(self) -> None:
        decision = self.gate.evaluate(_request())
        with self.assertRaises(AttributeError):
            decision.status = "BLOCK"  # type: ignore[misc]

    # ---- 事实 8：controller 不直接 import gate 模块 ----
    def test_09_controller_no_direct_import(self) -> None:
        import axiom.brain.canary_controller as c
        leaked = {"canary_controlled_execution", "ControlledExecutionGate", "ControlledExecutionDecision"}
        self.assertTrue(leaked.isdisjoint(set(vars(c).keys())),
                        f"controller leaks controlled execution: {leaked & set(vars(c).keys())}")

    def test_10_controller_delegates(self) -> None:
        controller = CanaryController()
        controller._runtime_boundary = CanaryRuntimeBoundary(
            controlled_execution_gate=ControlledExecutionGate(),
        )
        decision = controller.evaluate_execution_policy(_request())
        self.assertEqual(decision.status, "ALLOW")

    # ---- 事实 9：无 network imports ----
    def test_11_no_network_imports(self) -> None:
        import axiom.brain.canary_controlled_execution as m
        forbidden = {"requests", "httpx", "socket", "urllib"}
        self.assertTrue(forbidden.isdisjoint(set(vars(m).keys())),
                        f"controlled execution network leaked: {forbidden & set(vars(m).keys())}")

    # ---- 事实 10：无 runner 调用 ----
    def test_12_no_runner_calls(self) -> None:
        import axiom.brain.canary_controlled_execution as m
        self.assertNotIn("run_targeted_audit", set(vars(m).keys()),
                         "controlled execution module imports the Execution Runner")
        import inspect
        source = inspect.getsource(m)
        code_only = "\n".join(source.split('"""')[2:])
        for call in ("prepare_execution(", "execute(", "run(", ".execute(", ".run("):
            self.assertNotIn(call, code_only,
                             f"controlled execution module calls {call}")

    # ---- 事实 11：无 filesystem authorization loading ----
    def test_13_no_filesystem_authorization(self) -> None:
        import axiom.brain.canary_controlled_execution as m
        for mod in ("os", "json", "Path"):
            self.assertNotIn(mod, set(vars(m).keys()),
                             f"controlled execution module imports {mod} (filesystem access)")
        import inspect
        source = inspect.getsource(m)
        code_only = "\n".join(source.split('"""')[2:])
        self.assertNotIn("open(", code_only, "controlled execution module opens a file")
        self.assertNotIn("authorized_canary.json", code_only,
                         "controlled execution module references configs/local/authorized_canary.json in code")

    # ---- 事实 12：无 evidence 修改 / 无执行结果生成 ----
    def test_14_no_evidence_modification(self) -> None:
        import axiom.brain.canary_controlled_execution as m
        leaked = {"canary_evidence_binding", "canary_evidence_finalizer",
                  "canary_evidence_binding_store", "EvidenceBinding", "EvidenceFinalizer"}
        self.assertTrue(leaked.isdisjoint(set(vars(m).keys())),
                        f"controlled execution module touches evidence: {leaked & set(vars(m).keys())}")
        import inspect
        source = inspect.getsource(m)
        code_only = "\n".join(source.split('"""')[2:])
        self.assertNotIn("result", code_only.lower(),
                         "controlled execution module generates execution result")


if __name__ == "__main__":
    unittest.main()
