# -*- coding: utf-8 -*-
"""
CanaryRuntimeBoundary 最小闭环装配契约（AT33-36 合并 Runtime Boundary Integration Batch）。

对齐 PHASE6-FINAL-EVIDENCE-PACKAGE-BOUNDARY.md：

    terminal state -> request finalize -> CanaryRuntimeBoundary
        -> EvidenceFinalizer -> EvidenceBinding -> EvidenceBindingStore -> binding_id

事实 1-4（终态可 finalize）：COMPLETED / FAILED / BLOCKED / STOPPED -> 返回 binding_id。
事实 5（RUNNING 不允许 finalize）：非终态 -> CanaryRuntimeBoundaryError。
事实 6（binding store 保存成功）：store 可 load 返回的 binding_id。
事实 7（binding_id 可恢复）：load 恢复 evidence_anchor / audit_digest / verifier_signature / fingerprint。
事实 8（evidence 不可修改）：finalize 后 finding.evidence_refs 不变。
事实 9（verdict 不可修改）：finalize 后 finding.verdict 不变。
事实 10（无 network import）：runtime boundary 命名空间干净。
事实 11（无 runner import）：runtime boundary 不 import run_targeted_audit。
事实 12（无 authorization write）：finalize 不创建 configs/local/authorized_canary.json。

Controller 委托：controller.finalize(terminal_state, ...) -> binding_id（仅委托 runtime
boundary，不直接依赖 reporting / runner / network）。

禁止重复已有 AT25-32 测试覆盖：本文件只测「新增边界行为」（terminal-state 准入 +
controller -> runtime boundary -> store 闭环 + 不修改 finding/verdict）。

RED 证明（实现前运行）：
    ModuleNotFoundError: No module named 'axiom.brain.canary_evidence_runtime_boundary'
"""

import os
import sys
import unittest
from pathlib import Path

_CORE_SRC = os.path.join(
    os.path.dirname(os.path.abspath(__file__)), "..", "..", "packages", "core", "src",
)
if _CORE_SRC not in sys.path:
    sys.path.insert(0, _CORE_SRC)

from axiom.ast.models import EndpointIR  # noqa: E402
from axiom.brain.canary_runtime_boundary import (  # noqa: E402
    CanaryRuntimeBoundary,
    CanaryRuntimeBoundaryError,
)
from axiom.brain.canary_controller import CanaryController  # noqa: E402
from axiom.brain.canary_evidence_binding import EvidenceBinding  # noqa: E402
from axiom.brain.canary_evidence_binding_store import EvidenceBindingStore  # noqa: E402
from axiom.brain.canary_evidence_finalizer import EvidenceFinalizer  # noqa: E402
from axiom.brain.canary_audit_adapter import GateAuditEvent  # noqa: E402
from axiom.findings.models import (  # noqa: E402
    FindingRecord,
    Severity,
    TraceStep,
    VerificationSummary,
    Verdict,
)


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------
def _finding() -> FindingRecord:
    """独立复核已批准（independent_verified=True, verdict=VERIFIED）的 FindingRecord。"""
    return FindingRecord(
        finding_id="FINDING-001",
        verdict=Verdict.CONFIRMED,
        fingerprint="access_control:bypass",
        title="IDOR on /api/order",
        description="Cross-tenant object read.",
        root_cause="missing object-level authorization check",
        severity=Severity.HIGH,
        poc_code="curl -s -X GET https://ikuai8.com/api/order",
        trace=[
            TraceStep(step_type="sink", file_path="app.js", line=42, scope="handler", description="read order"),
        ],
        evidence_refs=["evidence-1", "evidence-2"],
        verification=VerificationSummary(
            independent_verified=True,
            verifier_id="verifier-1",
            verified_at="2026-10-11T00:00:00+00:00",
            verdict="VERIFIED",
            rationale="independently reproduced",
        ),
    )


def _events() -> list[GateAuditEvent]:
    return [
        GateAuditEvent(gate_name="authorization", decision="ALLOW", reason="ok"),
        GateAuditEvent(gate_name="scope", decision="ALLOW", reason="ok"),
        GateAuditEvent(gate_name="roe", decision="ALLOW", reason="ok"),
        GateAuditEvent(gate_name="verification", decision="ALLOW", reason="ok"),
        GateAuditEvent(gate_name="promotion", decision="ALLOW", reason="ok"),
    ]


def _endpoint() -> EndpointIR:
    return EndpointIR(method="GET", path="/api/order")


class CanaryRuntimeBoundaryContractTests(unittest.TestCase):
    """CanaryRuntimeBoundary 最小闭环装配契约。"""

    def setUp(self) -> None:
        self.store = EvidenceBindingStore()
        self.boundary = CanaryRuntimeBoundary(
            finalizer=EvidenceFinalizer(),
            binding=EvidenceBinding(),
            store=self.store,
        )
        self.controller = CanaryController()

    # ---- 事实 1-4：终态可 finalize ----
    def test_01_completed_can_finalize(self) -> None:
        bid = self.boundary.finalize(
            terminal_state="COMPLETED", audit_events=_events(),
            execution_trace_ref="output/execution.jsonl", finding=_finding(), endpoint=_endpoint(),
            target_scope="ikuai8.com",
        )
        self.assertIsInstance(bid, str)

    def test_02_failed_can_finalize(self) -> None:
        bid = self.boundary.finalize(
            terminal_state="FAILED", audit_events=_events(),
            execution_trace_ref="output/execution.jsonl", finding=_finding(),
        )
        self.assertIsInstance(bid, str)

    def test_03_blocked_can_finalize(self) -> None:
        bid = self.boundary.finalize(
            terminal_state="BLOCKED", audit_events=_events(),
            execution_trace_ref="output/execution.jsonl", finding=_finding(),
        )
        self.assertIsInstance(bid, str)

    def test_04_stopped_can_finalize(self) -> None:
        bid = self.boundary.finalize(
            terminal_state="STOPPED", audit_events=_events(),
            execution_trace_ref="output/execution.jsonl", finding=_finding(),
        )
        self.assertIsInstance(bid, str)

    # ---- 事实 5：RUNNING 不允许 finalize ----
    def test_05_running_cannot_finalize(self) -> None:
        with self.assertRaises(CanaryRuntimeBoundaryError):
            self.boundary.finalize(
                terminal_state="RUNNING", audit_events=_events(),
                execution_trace_ref="output/execution.jsonl", finding=_finding(),
            )

    def test_06_requested_cannot_finalize(self) -> None:
        with self.assertRaises(CanaryRuntimeBoundaryError):
            self.boundary.finalize(
                terminal_state="REQUESTED", audit_events=_events(),
                execution_trace_ref="output/execution.jsonl", finding=_finding(),
            )

    # ---- 事实 6/7：binding store 保存成功 + binding_id 可恢复 ----
    def test_07_store_save_and_recover(self) -> None:
        bid = self.boundary.finalize(
            terminal_state="COMPLETED", audit_events=_events(),
            execution_trace_ref="output/execution.jsonl", finding=_finding(), endpoint=_endpoint(),
            target_scope="ikuai8.com",
        )
        rec = self.store.load(bid)
        self.assertEqual(rec.status, "ALLOW")
        self.assertEqual(rec.evidence_anchor, "evidence-1,evidence-2")
        self.assertTrue(rec.audit_digest)
        self.assertEqual(rec.verifier_signature, "verifier-1@2026-10-11T00:00:00+00:00")
        self.assertEqual(rec.created_from_final_package, "access_control:bypass")

    # ---- 事实 8：evidence 不可修改 ----
    def test_08_evidence_not_modified(self) -> None:
        finding = _finding()
        before = list(finding.evidence_refs)
        self.boundary.finalize(
            terminal_state="COMPLETED", audit_events=_events(),
            execution_trace_ref="output/execution.jsonl", finding=finding, endpoint=_endpoint(),
            target_scope="ikuai8.com",
        )
        self.assertEqual(list(finding.evidence_refs), before)

    # ---- 事实 9：verdict 不可修改 ----
    def test_09_verdict_not_modified(self) -> None:
        finding = _finding()
        before = finding.verdict
        self.boundary.finalize(
            terminal_state="COMPLETED", audit_events=_events(),
            execution_trace_ref="output/execution.jsonl", finding=finding, endpoint=_endpoint(),
            target_scope="ikuai8.com",
        )
        self.assertEqual(finding.verdict, before)

    # ---- 事实 10：无 network import ----
    def test_10_no_network_imports(self) -> None:
        import axiom.brain.canary_runtime_boundary as mod
        forbidden = {"requests", "httpx", "socket", "urllib"}
        self.assertTrue(forbidden.isdisjoint(set(vars(mod).keys())),
                        f"network modules leaked: {forbidden & set(vars(mod).keys())}")

    # ---- 事实 11：无 runner import ----
    def test_11_no_runner_import(self) -> None:
        import axiom.brain.canary_runtime_boundary as mod
        self.assertNotIn("run_targeted_audit", set(vars(mod).keys()),
                         "runtime boundary imports the Execution Runner")

    # ---- 事实 12：无 authorization write ----
    def test_12_no_authorization_write(self) -> None:
        ow, ob = Path.write_text, Path.write_bytes

        def _w(self: Path, *a, **k) -> int:
            raise RuntimeError("runtime boundary wrote a file")

        def _wb(self: Path, *a, **k) -> int:
            raise RuntimeError("runtime boundary wrote bytes")

        Path.write_text, Path.write_bytes = _w, _wb
        try:
            self.boundary.finalize(
                terminal_state="COMPLETED", audit_events=_events(),
                execution_trace_ref="output/execution.jsonl", finding=_finding(), endpoint=_endpoint(),
                target_scope="ikuai8.com",
            )
            # save 2（FAILED + 不同 evidence content，避免 append-only 重复被拒）
            f2 = _finding()
            f2.evidence_refs = ["evidence-x"]
            self.boundary.finalize(terminal_state="FAILED", audit_events=_events(),
                                   execution_trace_ref="t", finding=f2)
            with self.assertRaises(CanaryRuntimeBoundaryError):
                self.boundary.finalize(terminal_state="RUNNING", audit_events=_events(),
                                       execution_trace_ref="t", finding=_finding())
        finally:
            Path.write_text, Path.write_bytes = ow, ob
        self.assertTrue(True)

    # ---- Controller 委托（仅新增边界行为）----
    def test_13_controller_finalize_delegates(self) -> None:
        bid = self.controller.finalize(
            terminal_state="COMPLETED", audit_events=_events(),
            execution_trace_ref="output/execution.jsonl", finding=_finding(), endpoint=_endpoint(),
            target_scope="ikuai8.com",
        )
        self.assertIsInstance(bid, str)

    def test_14_controller_finalize_rejects_non_terminal(self) -> None:
        with self.assertRaises(CanaryRuntimeBoundaryError):
            self.controller.finalize(
                terminal_state="RUNNING", audit_events=_events(),
                execution_trace_ref="output/execution.jsonl", finding=_finding(),
            )

    def test_15_controller_no_reverse_network_runner_report(self) -> None:
        import axiom.brain.canary_controller as c
        ns = set(vars(c))
        forbidden = {"requests", "httpx", "socket", "urllib", "run_targeted_audit", "reporting"}
        self.assertTrue(forbidden.isdisjoint(ns),
                        f"controller leaks: {forbidden & ns}")


if __name__ == "__main__":
    unittest.main()
