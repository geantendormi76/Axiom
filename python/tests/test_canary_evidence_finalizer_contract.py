# -*- coding: utf-8 -*-
"""
Evidence Finalizer 最小装配层契约（AT30）。

审计 / 约束 `axiom.brain.canary_evidence_finalizer.EvidenceFinalizer`：

    CanaryController -> Evidence Finalizer -> Existing Evidence primitives

事实 A（正常 finalize path）：terminal state / audit_events / verifier evidence / finding 齐备时，
    返回 FinalEvidencePackageRef(status="ALLOW")，且绑定 audit digest / verifier signature /
    evidence anchor。
事实 B（缺 audit events → fail closed）：audit_events 缺失/空 → BLOCK "missing audit events"。
事实 C（缺 verifier evidence → fail closed）：independent_verified 为假 / 未批准 →
    BLOCK "missing verifier evidence"。
事实 D（不修改 finding / verdict）：finalize 后 finding.verdict / verification / evidence_refs 不变。
事实 E（不触网）：模块命名空间不含 requests/httpx/socket/urllib；不 import run_targeted_audit。
事实 F（不写 authorization）：finalize 不创建 configs/local/authorized_canary.json。

RED 证明（实现前运行）：
    ModuleNotFoundError: No module named 'axiom.brain.canary_evidence_finalizer'
"""

import os
import sys
import unittest
from pathlib import Path

# 确保 core/src 可导入（与 pytest pythonpath 一致；独立运行时兜底）。
_CORE_SRC = os.path.join(
    os.path.dirname(os.path.abspath(__file__)), "..", "..", "packages", "core", "src",
)
if _CORE_SRC not in sys.path:
    sys.path.insert(0, _CORE_SRC)

from axiom.ast.models import EndpointIR  # noqa: E402
from axiom.brain.canary_audit_adapter import GateAuditEvent  # noqa: E402
from axiom.brain.canary_evidence_finalizer import (  # noqa: E402
    EvidenceFinalizer,
    FinalEvidencePackageRef,
)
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
def _verified_finding() -> FindingRecord:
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


def _unverified_finding() -> FindingRecord:
    f = _verified_finding()
    f.verification = VerificationSummary(independent_verified=False)
    return f


def _audit_events(passed: bool = True) -> list[GateAuditEvent]:
    return [
        GateAuditEvent(gate_name="authorization", decision="ALLOW" if passed else "BLOCK", reason="ok"),
        GateAuditEvent(gate_name="scope", decision="ALLOW" if passed else "BLOCK", reason="ok"),
        GateAuditEvent(gate_name="roe", decision="ALLOW" if passed else "BLOCK", reason="ok"),
        GateAuditEvent(gate_name="verification", decision="ALLOW" if passed else "BLOCK", reason="ok"),
        GateAuditEvent(gate_name="promotion", decision="ALLOW" if passed else "BLOCK", reason="ok"),
    ]


def _endpoint() -> EndpointIR:
    return EndpointIR(method="GET", path="/api/order")


class EvidenceFinalizerContractTests(unittest.TestCase):
    """EvidenceFinalizer 装配层契约。"""

    def setUp(self) -> None:
        self.finalizer = EvidenceFinalizer()

    # ---- 事实 A：正常 finalize path ----
    def test_01_normal_finalize_path_allows(self) -> None:
        finding = _verified_finding()
        ref = self.finalizer.finalize(
            terminal_state="COMPLETED",
            audit_events=_audit_events(passed=True),
            execution_trace_ref="output/execution.jsonl",
            finding=finding,
            endpoint=_endpoint(),
            target_scope="ikuai8.com",
        )
        self.assertEqual(ref.status, "ALLOW")
        self.assertEqual(ref.terminal_state, "COMPLETED")
        self.assertEqual(ref.finding_id, "FINDING-001")
        self.assertTrue(ref.audit_digest, "audit digest must be non-empty")
        self.assertEqual(ref.verifier_id, "verifier-1")
        self.assertEqual(ref.verification_verdict, "VERIFIED")
        self.assertEqual(ref.evidence_refs, ("evidence-1", "evidence-2"))
        self.assertTrue(ref.package_title, "composes BountySubmissionPackage when endpoint present")

    def test_02_ref_is_immutable(self) -> None:
        finding = _verified_finding()
        ref = self.finalizer.finalize(
            terminal_state="COMPLETED",
            audit_events=_audit_events(passed=True),
            execution_trace_ref="output/execution.jsonl",
            finding=finding,
        )
        with self.assertRaises(AttributeError):
            ref.status = "BLOCK"  # type: ignore[misc]

    # ---- 事实 B：缺 audit events → fail closed ----
    def test_03_missing_audit_events_fail_closed(self) -> None:
        finding = _verified_finding()
        ref = self.finalizer.finalize(
            terminal_state="COMPLETED",
            audit_events=None,
            execution_trace_ref="output/execution.jsonl",
            finding=finding,
        )
        self.assertEqual(ref.status, "BLOCK")
        self.assertIn("missing audit events", ref.reason)

    def test_03b_empty_audit_events_fail_closed(self) -> None:
        finding = _verified_finding()
        ref = self.finalizer.finalize(
            terminal_state="COMPLETED",
            audit_events=[],
            execution_trace_ref="output/execution.jsonl",
            finding=finding,
        )
        self.assertEqual(ref.status, "BLOCK")
        self.assertIn("missing audit events", ref.reason)

    # ---- 事实 C：缺 verifier evidence → fail closed ----
    def test_04_missing_verifier_evidence_fail_closed(self) -> None:
        finding = _unverified_finding()
        ref = self.finalizer.finalize(
            terminal_state="COMPLETED",
            audit_events=_audit_events(passed=True),
            execution_trace_ref="output/execution.jsonl",
            finding=finding,
        )
        self.assertEqual(ref.status, "BLOCK")
        self.assertIn("missing verifier evidence", ref.reason)

    def test_04b_unapproved_verdict_fail_closed(self) -> None:
        finding = _verified_finding()
        finding.verification = VerificationSummary(
            independent_verified=True, verifier_id="v", verified_at="2026-10-11T00:00:00+00:00",
            verdict="REJECTED", rationale="no",
        )
        ref = self.finalizer.finalize(
            terminal_state="COMPLETED",
            audit_events=_audit_events(passed=True),
            execution_trace_ref="output/execution.jsonl",
            finding=finding,
        )
        self.assertEqual(ref.status, "BLOCK")
        self.assertIn("missing verifier evidence", ref.reason)

    def test_05_missing_terminal_state_fail_closed(self) -> None:
        ref = self.finalizer.finalize(
            terminal_state=None,
            audit_events=_audit_events(passed=True),
            execution_trace_ref="output/execution.jsonl",
            finding=_verified_finding(),
        )
        self.assertEqual(ref.status, "BLOCK")
        self.assertIn("missing terminal state", ref.reason)

    def test_06_missing_finding_fail_closed(self) -> None:
        ref = self.finalizer.finalize(
            terminal_state="COMPLETED",
            audit_events=_audit_events(passed=True),
            execution_trace_ref="output/execution.jsonl",
            finding=None,
        )
        self.assertEqual(ref.status, "BLOCK")
        self.assertIn("missing finding reference", ref.reason)

    # ---- 事实 D：不修改 finding / verdict ----
    def test_07_does_not_modify_finding_or_verdict(self) -> None:
        finding = _verified_finding()
        before_verdict = finding.verdict
        before_verification = dict(finding.verification.__dict__)
        before_evidence = list(finding.evidence_refs)
        before_trace = [(t.step_type, t.file_path, t.line) for t in finding.trace]

        self.finalizer.finalize(
            terminal_state="COMPLETED",
            audit_events=_audit_events(passed=True),
            execution_trace_ref="output/execution.jsonl",
            finding=finding,
            endpoint=_endpoint(),
            target_scope="ikuai8.com",
        )

        self.assertEqual(finding.verdict, before_verdict)
        self.assertEqual(dict(finding.verification.__dict__), before_verification)
        self.assertEqual(list(finding.evidence_refs), before_evidence)
        self.assertEqual([(t.step_type, t.file_path, t.line) for t in finding.trace], before_trace)

    # ---- 事实 E：不触网 ----
    def test_08_no_network_imports(self) -> None:
        import axiom.brain.canary_evidence_finalizer as mod
        forbidden = {"requests", "httpx", "socket", "urllib"}
        self.assertTrue(forbidden.isdisjoint(set(vars(mod).keys())),
                        f"network modules leaked: {forbidden & set(vars(mod).keys())}")
        self.assertNotIn("run_targeted_audit", set(vars(mod).keys()),
                         "finalizer imports the Execution Runner")

    # ---- 事实 F：不写 authorization ----
    def test_09_no_authorization_file_written(self) -> None:
        ow, ob = Path.write_text, Path.write_bytes

        def _w(self: Path, *a, **k) -> int:
            raise RuntimeError("finalizer wrote a file")

        def _wb(self: Path, *a, **k) -> int:
            raise RuntimeError("finalizer wrote bytes")

        Path.write_text, Path.write_bytes = _w, _wb
        try:
            finding = _verified_finding()
            # 有 / 无 endpoint 两条路径都应 Fail-Closed 且不写文件。
            self.finalizer.finalize(
                terminal_state="COMPLETED", audit_events=_audit_events(passed=True),
                execution_trace_ref="output/execution.jsonl", finding=finding, endpoint=_endpoint(),
                target_scope="ikuai8.com",
            )
            self.finalizer.finalize(
                terminal_state="COMPLETED", audit_events=_audit_events(passed=True),
                execution_trace_ref="output/execution.jsonl", finding=finding,
            )
            self.finalizer.finalize(
                terminal_state=None, audit_events=_audit_events(passed=True),
                execution_trace_ref="output/execution.jsonl", finding=finding,
            )
        finally:
            Path.write_text, Path.write_bytes = ow, ob
        self.assertTrue(True)


if __name__ == "__main__":
    unittest.main()
