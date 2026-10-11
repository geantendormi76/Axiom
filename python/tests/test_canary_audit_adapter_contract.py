# -*- coding: utf-8 -*-
"""
CanaryAuditAdapter Gate 审计事件契约：GateDecision -> Audit Record Adapter -> Structured Decision Event。

审计 / 约束 `axiom.brain.canary_audit_adapter.CanaryAuditAdapter` 的 Gate 决策 -> 审计事件映射语义（TDD RED→GREEN）：

  事实 A（Audit Event Model）：GateAuditEvent 最小字段完整 —— gate_name / decision / reason / timestamp。
  事实 B（Gate Result -> Audit Event）：passed==True -> "ALLOW"；passed==False -> "BLOCK"。
  事实 C（Fail Closed）：输入 GateDecision 缺失（None / 非 GateDecision）-> "BLOCK"，reason="missing gate decision"。
  事实 D（不变量）：Adapter 不能 创建 authorization / 修改 verdict / 调用网络 / 执行 runner。

禁止：接 Execution Runner、接真实授权、执行 Canary、修改 scope.py / verification.py /
PromotionGate / IndependentVerifier / reporting/models.py / run_targeted_audit.py / configs/local/*。
纯内存适配器；不访问公网。
"""

import os
import sys
import unittest
from datetime import datetime, timezone
from pathlib import Path

_CORE_SRC = os.path.join(
    os.path.dirname(os.path.abspath(__file__)), "..", "..", "packages", "core", "src",
)
if _CORE_SRC not in sys.path:
    sys.path.insert(0, _CORE_SRC)

from axiom.brain.canary_audit_adapter import CanaryAuditAdapter, GateAuditEvent  # noqa: E402
from axiom.brain.canary_controller import (  # noqa: E402
    GATE_ORDER,
    GateContext,
    GateDecision,
    CanaryController,
)


def _pass(gate: str = "authorization", reason: str = "ok") -> GateDecision:
    return GateDecision(gate=gate, passed=True, reason=reason)


def _fail(gate: str = "roe", reason: str = "method not allowed") -> GateDecision:
    return GateDecision(gate=gate, passed=False, reason=reason)


class CanaryAuditAdapterContractTests(unittest.TestCase):
    """CanaryAuditAdapter Gate 审计事件契约。"""

    # ---- 事实 A：Audit Event Model ----
    def test_01_has_required_fields(self) -> None:
        event = GateAuditEvent(gate_name="scope", decision="ALLOW", reason="ok",
                               timestamp="2026-10-11T00:00:00+00:00")
        self.assertEqual((event.gate_name, event.decision, event.reason, event.timestamp),
                         ("scope", "ALLOW", "ok", "2026-10-11T00:00:00+00:00"))
        self.assertTrue(event.timestamp)

    def test_02_timestamp_iso8601_utc(self) -> None:
        event = CanaryAuditAdapter().record(_pass())
        self.assertEqual(datetime.fromisoformat(event.timestamp).tzinfo, timezone.utc)

    # ---- 事实 B：Gate Result -> Audit Event ----
    def test_03_pass_maps_to_allow(self) -> None:
        event = CanaryAuditAdapter().record(_pass(gate="verification", reason="verified"))
        self.assertEqual((event.decision, event.gate_name, event.reason), ("ALLOW", "verification", "verified"))

    def test_04_fail_maps_to_block(self) -> None:
        event = CanaryAuditAdapter().record(_fail(gate="roe", reason="method not allowed"))
        self.assertEqual((event.decision, event.gate_name, event.reason), ("BLOCK", "roe", "method not allowed"))

    def test_05_empty_reason_defaults_to_state(self) -> None:
        self.assertEqual(CanaryAuditAdapter().record(_pass(reason="")).reason, "allowed")
        self.assertEqual(CanaryAuditAdapter().record(_fail(reason="")).reason, "gate rejected")

    # ---- 事实 C：Fail Closed ----
    def test_06_none_is_fail_closed_block(self) -> None:
        event = CanaryAuditAdapter().record(None)
        self.assertEqual((event.decision, event.reason), ("BLOCK", "missing gate decision"))

    def test_07_non_gatedecision_is_fail_closed_block(self) -> None:
        event = CanaryAuditAdapter().record(object())
        self.assertEqual((event.decision, event.reason), ("BLOCK", "missing gate decision"))

    # ---- 事实 D：不变量 ----
    def test_08_no_network_imports(self) -> None:
        import axiom.brain.canary_audit_adapter as mod
        net = {"socket", "http", "urllib", "requests", "urllib3", "asyncio"}
        self.assertEqual(net & set(vars(mod).keys()), set(), "adapter binds network modules")

    def test_09_no_file_io(self) -> None:
        ow, ob = Path.write_text, Path.write_bytes

        def _w(self: Path, *a, **k) -> int:
            raise RuntimeError("adapter wrote a file")

        def _wb(self: Path, *a, **k) -> int:
            raise RuntimeError("adapter wrote bytes")

        Path.write_text, Path.write_bytes = _w, _wb
        try:
            CanaryAuditAdapter().record(_pass())
            CanaryAuditAdapter().record(_fail())
            CanaryAuditAdapter().record(None)
        finally:
            Path.write_text, Path.write_bytes = ow, ob
        self.assertTrue(True)

    def test_10_no_verdict_modification(self) -> None:
        import axiom.brain.canary_audit_adapter as mod
        cls = mod.CanaryAuditAdapter
        methods = {m for m in dir(cls) if not m.startswith("__")}
        self.assertFalse({m for m in methods if "verdict" in m.lower()},
                         "adapter exposes verdict-mutating methods")
        # 输入 GateDecision 经 record 后 passed 不变（frozen 不可变 + adapter 不写回）。
        d = _pass()
        CanaryAuditAdapter().record(d)
        self.assertTrue(d.passed)

    def test_11_no_runner_execution(self) -> None:
        import axiom.brain.canary_audit_adapter as mod
        cls = mod.CanaryAuditAdapter
        methods = {m for m in dir(cls) if not m.startswith("__")}
        self.assertFalse({m for m in methods if m in {"run", "execute", "execute_runner", "run_pipeline"}},
                         "adapter exposes runner-execution methods")
        self.assertNotIn("run_targeted_audit", set(vars(mod).keys()),
                         "adapter imports run_targeted_audit")

    def test_12_no_authorization_file_created(self) -> None:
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
            for d in (_pass(), _fail(), None):
                CanaryAuditAdapter().record(d)
        finally:
            Path.write_text, Path.write_bytes = ow, ob
        self.assertTrue(all("authorized_canary.json" not in p for p in seen),
                        f"adapter created authorization file(s): {seen}")


class CanaryControllerAuditIntegrationTests(unittest.TestCase):
    """CanaryController 每次 gate 决策产生结构化 Audit Decision Record 的集成契约。

    证明：GateDecision -> Audit Record Adapter -> Structured Decision Event 链在 Controller 内贯通。
    """

    def _all_pass_controller(self) -> CanaryController:
        g: dict[str, GateCallable] = {}
        for name in GATE_ORDER:
            g[name] = lambda ctx, _n=name: GateDecision(gate=_n, passed=True, reason="ok")
        return CanaryController(gates=g)

    def test_13_controller_produces_audit_event_per_gate(self) -> None:
        """全 PASS：audit_events 数量 == gate 数量，且全部 ALLOW。"""
        c = self._all_pass_controller()
        c.evaluate(GateContext(target="ikuai8.com", method="GET"))
        self.assertEqual(len(c.audit_events), len(GATE_ORDER))
        self.assertTrue(all(e.decision == "ALLOW" for e in c.audit_events))
        self.assertEqual([e.gate_name for e in c.audit_events], list(GATE_ORDER))

    def test_14_audit_event_reflects_failing_gate(self) -> None:
        """FAIL：审计轨迹含 FAIL gate 的 BLOCK 事件，且截断在 FAIL gate。"""
        g: dict[str, GateCallable] = {}
        for i, name in enumerate(GATE_ORDER):
            if name == "roe":
                g[name] = lambda ctx, _n=name: GateDecision(gate=_n, passed=False, reason="method not allowed")
            else:
                g[name] = lambda ctx, _n=name: GateDecision(gate=_n, passed=True, reason="ok")
        c = CanaryController(gates=g)
        outcome = c.evaluate(GateContext(target="ikuai8.com", method="GET"))
        self.assertEqual(outcome.verdict, "BLOCK")
        # GATE_ORDER = (authorization, scope, roe, ...); roe 为第 3 个 gate (index 2)。
        # authorization/scope 为 ALLOW，roe 本身为 BLOCK，之后截断。
        self.assertEqual(c.audit_events[0].decision, "ALLOW")
        self.assertEqual(c.audit_events[0].gate_name, "authorization")
        self.assertEqual(c.audit_events[1].decision, "ALLOW")
        self.assertEqual(c.audit_events[1].gate_name, "scope")
        self.assertEqual(c.audit_events[2].decision, "BLOCK")
        self.assertEqual(c.audit_events[2].gate_name, "roe")
        self.assertEqual(len(c.audit_events), 3)

    def test_15_unwired_gate_produces_fail_closed_audit_event(self) -> None:
        """未接线 gate：audit_events 含 Fail-Closed 事件 (BLOCK / missing gate decision)。"""
        c = CanaryController(gates={})
        outcome = c.evaluate(GateContext(target="ikuai8.com", method="GET"))
        self.assertEqual(outcome.verdict, "BLOCK")
        self.assertEqual(len(c.audit_events), 1)
        self.assertEqual((c.audit_events[0].decision, c.audit_events[0].reason),
                         ("BLOCK", "missing gate decision"))

    def test_16_audit_events_reset_each_evaluate(self) -> None:
        """单次 evaluate 的审计轨迹自洽（每次调用重置，长度 == 该次评估的 gate 数）。"""
        c = self._all_pass_controller()
        c.evaluate(GateContext(target="ikuai8.com", method="GET"))
        first_len = len(c.audit_events)
        c.evaluate(GateContext(target="ikuai8.com", method="GET"))
        self.assertEqual(first_len, len(GATE_ORDER))
        self.assertEqual(len(c.audit_events), len(GATE_ORDER))

    def test_17_audit_adapter_no_network_via_controller(self) -> None:
        """Controller 经 adapter 产生审计事件时不触碰网络。"""
        import socket
        real = socket.socket

        def _boom(*a, **k):
            raise RuntimeError("controller opened a socket")

        socket.socket = _boom
        try:
            c = self._all_pass_controller()
            c.evaluate(GateContext(target="ikuai8.com", method="GET"))
        finally:
            socket.socket = real
        self.assertTrue(all(e.decision == "ALLOW" for e in c.audit_events))


if __name__ == "__main__":
    unittest.main()
