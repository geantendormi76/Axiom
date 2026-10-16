# -*- coding: utf-8 -*-
"""
Gate Adapter 适配层契约：CanaryController -> Adapter Layer -> 5 Real Gate Adapters。

审计 / 约束 `axiom.brain.canary_contracts.GateAdapter` 协议、
`axiom.brain.canary_gate_adapters` 下的 5 个 Gate Adapter，以及
`CanaryController.evaluate(adapter_bundle=...)` 接线（TDD RED→GREEN）。

事实 A（正常路径）：每个 adapter 在注入 backing capability 时可委托已有组件返回 PASS/FAIL。
事实 B（Fail-Closed）：backing=None 时，5 个 adapter 全部 GateDecision(passed=False / BLOCK)。
事实 C（顺序固定）：adapter_bundle 严格按 GATE_ORDER 调用。
事实 D（不变量）：adapter 不 import requests/httpx/socket/urllib；不创建
              authorized_canary.json；不修改 FindingRecord.verdict；不调用 runner。
事实 E（Controller 集成）：controller(adapter_bundle=...) 继续经 AT27 AuditAdapter 产生
              audit_events；未接线 adapter → Fail-Closed BLOCK。

RED 证明（实现前运行）：
    ModuleNotFoundError: No module named 'axiom.brain.canary_gate_adapters'
    ModuleNotFoundError: No module named 'axiom.brain.canary_contracts'
"""

import os
import sys
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

# 确保 core/src 可导入（与 pytest pythonpath 一致；独立运行时兜底）。
_CORE_SRC = os.path.join(
    os.path.dirname(os.path.abspath(__file__)), "..", "..", "packages", "core", "src",
)
if _CORE_SRC not in sys.path:
    sys.path.insert(0, _CORE_SRC)

from axiom.brain.canary_contracts import GateAdapter  # noqa: E402
from axiom.brain.canary_gate_adapters import (  # noqa: E402
    AuthorizationGateAdapter,
    PromotionGateAdapter,
    RoEGateAdapter,
    ScopeGateAdapter,
    VerificationGateAdapter,
)
from axiom.brain.canary_controller import (  # noqa: E402
    CanaryController,
    GateContext,
    GATE_ORDER,
    GateDecision,
)
from axiom.brain.scope import (  # noqa: E402
    CanaryAuthorizationRecord,
    ResearchScope,
    RoEEnforcementGate,
)
from axiom.findings.models import (  # noqa: E402
    FindingRecord,
    Severity,
    TraceStep,
    VerificationSummary,
    Verdict,
)
from axiom.gates.verification import (  # noqa: E402
    IndependentVerifier,
    PromotionGate,
    VerificationVerdict,
)


# ---------------------------------------------------------------------------
# Builder helpers
# ---------------------------------------------------------------------------
def _auth_record(target: str = "ikuai8.com", valid_until_days: int = 1) -> CanaryAuthorizationRecord:
    now = datetime.now(timezone.utc)
    return CanaryAuthorizationRecord(
        authorization_id="auth-test",
        target_domain=target,
        authorized_by="human-owner",
        authorized_at=(now - timedelta(days=1)).isoformat(),
        valid_until=(now + timedelta(days=valid_until_days)).isoformat(),
    )


def _valid_scope(target: str = "ikuai8.com") -> ResearchScope:
    # 外部主机发包要求 scope 携带 authorization_record（RoEEnforcementGate Fail-Closed 语义）。
    return ResearchScope(target_domain=target, authorization_record=_auth_record(target))


def _verified_finding() -> FindingRecord:
    """NEEDS_VALIDATION + trace + evidence_refs：IndependentVerifier 会返回 VERIFIED。"""
    return FindingRecord(
        finding_id="F-VER",
        verdict=Verdict.NEEDS_VALIDATION,
        fingerprint="fp-verify",
        title="Access Control Bypass",
        description="Probe breached boundary",
        trace=[TraceStep(step_type="sink", file_path="app.js", line=1, scope="handler", description="x")],
        evidence_refs=["evidence-1"],
        unresolved_blocker="pending independent verification",
    )


def _promotable_finding() -> FindingRecord:
    """CONFIRMED + schema 全满足 + 已批准独立复核：PromotionGate.is_promotable == True。"""
    now = datetime.now(timezone.utc).isoformat()
    finding = FindingRecord(
        finding_id="F-PROM",
        verdict=Verdict.CONFIRMED,
        fingerprint="fp-promo",
        title="Access Control Bypass",
        description="Probe breached boundary",
        root_cause="authentication boundary defeated",
        severity=Severity.HIGH,
        trace=[TraceStep(step_type="sink", file_path="app.js", line=1, scope="handler", description="x")],
        evidence_refs=["evidence-1"],
        unresolved_blocker=None,
    )
    finding.verification = VerificationSummary(
        independent_verified=True,
        verifier_id="verifier-1",
        verified_at=now,
        verdict=VerificationVerdict.VERIFIED.value,
        rationale="independently verified",
    )
    return finding


def _ctx(
    target: str = "ikuai8.com",
    method: str = "GET",
    finding: FindingRecord | None = None,
    metadata: dict | None = None,
) -> GateContext:
    return GateContext(target=target, method=method, finding=finding, metadata=metadata or {})


class TestGateAdapterProtocol(unittest.TestCase):
    """GateAdapter 协议一致性。"""

    def test_01_all_adapters_conform_to_protocol(self) -> None:
        """5 个 adapter 均为 GateAdapter 协议实例（runtime_checkable）。"""
        adapters = [
            AuthorizationGateAdapter(_auth_record()),
            ScopeGateAdapter(_valid_scope()),
            RoEGateAdapter(_valid_scope()),
            VerificationGateAdapter(IndependentVerifier("v-1")),
            PromotionGateAdapter(PromotionGate),
        ]
        for adapter in adapters:
            self.assertIsInstance(adapter, GateAdapter, f"{adapter!r} conforms to GateAdapter")
            self.assertTrue(hasattr(adapter, "evaluate"))


class TestAuthorizationGateAdapter(unittest.TestCase):
    """AuthorizationGateAdapter 委托 CanaryAuthorizationRecord。"""

    def test_02_pass_when_record_covers_host(self) -> None:
        adapter = AuthorizationGateAdapter(_auth_record())
        decision = adapter.evaluate(_ctx(target="ikuai8.com"))
        self.assertTrue(decision.passed, decision.reason)
        self.assertEqual(decision.gate, "authorization")

    def test_03_fail_when_host_not_covered(self) -> None:
        adapter = AuthorizationGateAdapter(_auth_record())
        decision = adapter.evaluate(_ctx(target="evil.com"))
        self.assertFalse(decision.passed)

    def test_04_fail_when_out_of_window(self) -> None:
        adapter = AuthorizationGateAdapter(_auth_record(valid_until_days=-1))  # 已过期
        decision = adapter.evaluate(_ctx(target="ikuai8.com"))
        self.assertFalse(decision.passed)

    def test_05_missing_backing_blocks(self) -> None:
        decision = AuthorizationGateAdapter(None).evaluate(_ctx())
        self.assertFalse(decision.passed)


class TestScopeGateAdapter(unittest.TestCase):
    """ScopeGateAdapter 委托 RoEEnforcementGate 的 host scope 检查。"""

    def test_06_pass_when_host_in_scope(self) -> None:
        adapter = ScopeGateAdapter(_valid_scope())
        decision = adapter.evaluate(_ctx(target="ikuai8.com"))
        self.assertTrue(decision.passed, decision.reason)
        self.assertEqual(decision.gate, "scope")

    def test_07_fail_when_host_out_of_scope(self) -> None:
        adapter = ScopeGateAdapter(_valid_scope())
        decision = adapter.evaluate(_ctx(target="sub.example.org"))
        self.assertFalse(decision.passed)

    def test_08_missing_backing_blocks(self) -> None:
        decision = ScopeGateAdapter(None).evaluate(_ctx())
        self.assertFalse(decision.passed)


class TestRoEGateAdapter(unittest.TestCase):
    """RoEGateAdapter 委托 RoEEnforcementGate 的 method/engagement 检查。"""

    def test_09_pass_get(self) -> None:
        adapter = RoEGateAdapter(_valid_scope())
        decision = adapter.evaluate(_ctx(target="ikuai8.com", method="GET"))
        self.assertTrue(decision.passed, decision.reason)

    def test_10_fail_destructive_method(self) -> None:
        adapter = RoEGateAdapter(_valid_scope())
        decision = adapter.evaluate(_ctx(target="ikuai8.com", method="DELETE"))
        self.assertFalse(decision.passed)

    def test_11_missing_backing_blocks(self) -> None:
        decision = RoEGateAdapter(None).evaluate(_ctx())
        self.assertFalse(decision.passed)


class TestVerificationGateAdapter(unittest.TestCase):
    """VerificationGateAdapter 委托 IndependentVerifier.verify。"""

    def test_12_pass_when_independently_verified(self) -> None:
        # 成功路径必须显式提供有效的发起者标识（缺失身份须 Fail-Closed）。
        verifier = IndependentVerifier(verifier_id="verifier-1")
        adapter = VerificationGateAdapter(verifier)
        decision = adapter.evaluate(
            _ctx(finding=_verified_finding(), metadata={"originator_id": "agent-hunter-alpha"})
        )
        self.assertTrue(decision.passed, decision.reason)
        self.assertEqual(decision.gate, "verification")

    def test_12b_blocks_when_originator_id_missing(self) -> None:
        # metadata 缺少 originator_id：不得通过，不得产生 VERIFIED 结果。
        verifier = IndependentVerifier(verifier_id="verifier-1")
        adapter = VerificationGateAdapter(verifier)
        decision = adapter.evaluate(_ctx(finding=_verified_finding()))
        self.assertFalse(decision.passed, decision.reason)
        self.assertEqual(decision.gate, "verification")

    def test_12c_blocks_when_originator_id_is_placeholder(self) -> None:
        # 占位标识 "unknown-originator" 不得作为有效身份放行。
        verifier = IndependentVerifier(verifier_id="verifier-1")
        adapter = VerificationGateAdapter(verifier)
        decision = adapter.evaluate(
            _ctx(finding=_verified_finding(), metadata={"originator_id": "unknown-originator"})
        )
        self.assertFalse(decision.passed, decision.reason)
        self.assertEqual(decision.gate, "verification")

    def test_13_fail_when_not_verified(self) -> None:
        verifier = IndependentVerifier(verifier_id="verifier-1")
        adapter = VerificationGateAdapter(verifier)
        finding = _verified_finding()
        finding.verdict = Verdict.REJECTED  # 已拒绝 -> verify 返回 REJECTED
        decision = adapter.evaluate(_ctx(finding=finding))
        self.assertFalse(decision.passed)

    def test_14_missing_backing_blocks(self) -> None:
        decision = VerificationGateAdapter(None).evaluate(_ctx(finding=_verified_finding()))
        self.assertFalse(decision.passed)

    def test_15_does_not_modify_verdict(self) -> None:
        verifier = IndependentVerifier(verifier_id="verifier-1")
        adapter = VerificationGateAdapter(verifier)
        finding = _verified_finding()
        before = finding.verdict
        adapter.evaluate(_ctx(finding=finding))
        self.assertEqual(finding.verdict, before, "adapter must not modify FindingRecord.verdict")


class TestPromotionGateAdapter(unittest.TestCase):
    """PromotionGateAdapter 委托 PromotionGate.is_promotable（须显式注入）。"""

    def test_16_pass_when_promotable(self) -> None:
        adapter = PromotionGateAdapter(PromotionGate)
        decision = adapter.evaluate(_ctx(finding=_promotable_finding()))
        self.assertTrue(decision.passed, decision.reason)
        self.assertEqual(decision.gate, "promotion")

    def test_17_fail_when_not_promotable(self) -> None:
        adapter = PromotionGateAdapter(PromotionGate)
        decision = adapter.evaluate(_ctx(finding=_verified_finding()))  # NEEDS_VALIDATION
        self.assertFalse(decision.passed)

    def test_18_missing_backing_blocks(self) -> None:
        decision = PromotionGateAdapter(None).evaluate(_ctx(finding=_promotable_finding()))
        self.assertFalse(decision.passed)


class TestAdapterBundleOrdering(unittest.TestCase):
    """adapter_bundle 按固定 GATE_ORDER 调用（事实 C）。"""

    def test_19_bundle_called_in_gate_order(self) -> None:
        order: list[str] = []

        class _RecordingAdapter:
            """测试用 GateAdapter：记录调用顺序并返回 PASS。"""

            def __init__(self, name: str) -> None:
                self._name = name

            def evaluate(self, ctx: GateContext) -> GateDecision:
                order.append(self._name)
                return GateDecision(gate=self._name, passed=True, reason="ok")

        bundle = {name: _RecordingAdapter(name) for name in GATE_ORDER}
        controller = CanaryController()
        controller.evaluate(_ctx(), adapter_bundle=bundle)
        self.assertEqual(order, list(GATE_ORDER))


class TestAdapterInvariants(unittest.TestCase):
    """不变量（事实 D）。"""

    def test_20_no_network_imports(self) -> None:
        import axiom.brain.canary_gate_adapters as mod
        forbidden = {"requests", "httpx", "socket", "urllib"}
        self.assertTrue(forbidden.isdisjoint(set(vars(mod).keys())),
                        f"network modules leaked into adapter namespace: {forbidden & set(vars(mod).keys())}")

    def test_21_no_runner_import(self) -> None:
        import axiom.brain.canary_gate_adapters as mod
        self.assertNotIn("run_targeted_audit", set(vars(mod).keys()),
                         "adapter imports the Execution Runner")

    def test_22_no_file_creation(self) -> None:
        ow, ob = Path.write_text, Path.write_bytes

        def _w(self: Path, *a, **k) -> int:
            raise RuntimeError("adapter wrote a file")

        def _wb(self: Path, *a, **k) -> int:
            raise RuntimeError("adapter wrote bytes")

        Path.write_text, Path.write_bytes = _w, _wb
        try:
            record = _auth_record()
            scope = _valid_scope()
            for adapter in (
                AuthorizationGateAdapter(record),
                ScopeGateAdapter(scope),
                RoEGateAdapter(scope),
                VerificationGateAdapter(IndependentVerifier("v-1")),
                PromotionGateAdapter(PromotionGate),
            ):
                adapter.evaluate(_ctx(finding=_promotable_finding()))
            # 未接线 adapter 也应 Fail-Closed 且不写文件。
            for adapter in (AuthorizationGateAdapter(None), ScopeGateAdapter(None),
                            RoEGateAdapter(None), VerificationGateAdapter(None),
                            PromotionGateAdapter(None)):
                adapter.evaluate(_ctx())
        finally:
            Path.write_text, Path.write_bytes = ow, ob
        self.assertTrue(True)

    def test_23_no_authorization_file_created(self) -> None:
        """adapter 不创建 configs/local/authorized_canary.json（注入 record，不 load 文件）。"""
        ow, ob = Path.write_text, Path.write_bytes
        seen: list[str] = []

        def _w(self: Path, *a, **k) -> int:
            seen.append(str(self))
            return 0

        def _wb(self: Path, *a, **k) -> int:
            seen.append(str(self))
            return 0

        Path.write_text, Path.write_bytes = _w, _wb
        try:
            AuthorizationGateAdapter(_auth_record()).evaluate(_ctx())
        finally:
            Path.write_text, Path.write_bytes = ow, ob
        self.assertTrue(all("authorized_canary.json" not in p for p in seen),
                        f"adapter created authorization file(s): {seen}")

    def test_24_no_verdict_mutation_full(self) -> None:
        """PromotionGateAdapter 只读委托 is_promotable，不改 verdict。"""
        adapter = PromotionGateAdapter(PromotionGate)
        finding = _promotable_finding()
        before = finding.verdict
        adapter.evaluate(_ctx(finding=finding))
        self.assertEqual(finding.verdict, before)


class TestControllerAdapterIntegration(unittest.TestCase):
    """Controller adapter_bundle 与 AT27 AuditAdapter 集成（事实 E）。"""

    def _bundle(self, target: str = "ikuai8.com", method: str = "GET") -> dict:
        return {
            "authorization": AuthorizationGateAdapter(_auth_record(target)),
            "scope": ScopeGateAdapter(_valid_scope(target)),
            "roe": RoEGateAdapter(_valid_scope(target)),
            "verification": VerificationGateAdapter(IndependentVerifier("verifier-1")),
            "promotion": PromotionGateAdapter(PromotionGate),
        }

    def test_25_adapter_bundle_allows_and_audits(self) -> None:
        controller = CanaryController()
        # 独立复核适配层须携带有效发起者标识（缺失身份 Fail-Closed）。
        outcome = controller.evaluate(_ctx(target="ikuai8.com", method="GET",
                                           finding=_promotable_finding(),
                                           metadata={"originator_id": "agent-hunter-alpha"}),
                                      adapter_bundle=self._bundle())
        self.assertEqual(outcome.verdict, "ALLOW")
        self.assertEqual(len(controller.audit_events), len(GATE_ORDER))
        self.assertEqual([e.gate_name for e in controller.audit_events], list(GATE_ORDER))

    def test_26_adapter_bundle_blocks_on_failure(self) -> None:
        controller = CanaryController()
        # authorization 记录只覆盖 ikuai8.com，target 越界 -> BLOCK。
        outcome = controller.evaluate(_ctx(target="evil.com", method="GET"),
                                      adapter_bundle=self._bundle(target="ikuai8.com"))
        self.assertEqual(outcome.verdict, "BLOCK")
        self.assertEqual(controller.audit_events[0].decision, "BLOCK")
        self.assertEqual(controller.audit_events[0].gate_name, "authorization")

    def test_27_unwired_adapter_is_fail_closed_block(self) -> None:
        controller = CanaryController()
        bundle = {"authorization": AuthorizationGateAdapter(_auth_record())}  # 缺其余
        outcome = controller.evaluate(_ctx(), adapter_bundle=bundle)
        self.assertEqual(outcome.verdict, "BLOCK")
        self.assertIn("not wired", outcome.block_reason)

    def test_28_gates_injection_still_compatible(self) -> None:
        """无 adapter_bundle 时保持原 gates 注入兼容（不破坏 AT26）。"""
        def _pass(ctx: GateContext) -> GateDecision:
            return GateDecision(gate="authorization", passed=True, reason="ok")

        controller = CanaryController(gates={"authorization": _pass})
        # 未接线 gate -> Fail-Closed BLOCK（原语义）。
        outcome = controller.evaluate(_ctx())
        self.assertEqual(outcome.verdict, "BLOCK")


if __name__ == "__main__":
    unittest.main()
