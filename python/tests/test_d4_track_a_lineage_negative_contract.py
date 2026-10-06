# -*- coding: utf-8 -*-
"""
Phase 4: 轨道 A 离线单端点全链路垂直 MVP (Track A Lineage Hardening) 负向架构测试
严格遵循 RED Phase 规范：证明既有 test_benchmark_track_a_e2e.py 存在跳过独立复核与单一晋级边的断链漏洞。
"""

import unittest
from pathlib import Path

from axiom.brain.scope import ResearchScope, RoEEnforcementGate  # noqa: F401
from axiom.findings.models import (
    FindingRecord,
    Remediation,
    Severity,
    TraceStep,
    Verdict,
    VerificationSummary,
)
from axiom.gates.verification import (
    IndependenceViolationError,
    IndependentVerifier,
    PromotionGate,
    PromotionGateError,
    VerificationResult,
    VerificationVerdict,
)

REPO_ROOT = Path(__file__).resolve().parents[2]


class TrackALineageNegativeContractTests(unittest.TestCase):
    """轨道 A 12 步不可逆因果全真值链负向防线测试"""

    def setUp(self) -> None:
        self.finding = FindingRecord(
            finding_id="FINDING-TEST-LINEAGE-01",
            verdict=Verdict.NEEDS_VALIDATION,
            fingerprint="fp:auth:orders:001",
            title="Access Control Defect",
            description="Breached by automated variant",
            root_cause="Missing control",
            endpoint_refs=["GET:/ok"],
            evidence_refs=["ev:test:001"],
            trace=[TraceStep(step_type="sink", file_path="app.py", line=10, scope="fn", description="sink reached")],
            remediation=Remediation(summary="Fix auth", guidance="Add middleware"),
            unresolved_blocker="Pending independent verification",
        )

    def test_01_lineage_strictly_rejects_self_verification(self) -> None:
        """【因果链 10】独立复核硬门禁：发现者绝不能自我签署复核事实"""
        verifier = IndependentVerifier(verifier_id="auditor-alice")
        with self.assertRaises(IndependenceViolationError):
            verifier.verify(
                finding=self.finding,
                originator_id="auditor-alice",  # 试图自我复核
            )

    def test_02_promotion_gate_strictly_rejects_prematurely_confirmed_finding(self) -> None:
        """【因果链 11】单一晋级边守门：已处于 CONFIRMED 的发现严禁再次进入 promote()"""
        confirmed_finding = FindingRecord(
            finding_id="FINDING-ALREADY-CONFIRMED",
            verdict=Verdict.CONFIRMED,  # 已经盖章
            fingerprint="fp:auth:orders:002",
            title="Pre-confirmed defect",
            description="Pre-confirmed defect description",
            endpoint_refs=["GET:/ok"],
            evidence_refs=["ev:test:002"],
            trace=[TraceStep(step_type="sink", file_path="app.py", line=1, scope="fn", description="sink")],
            severity=Severity.HIGH,
            verification=VerificationSummary(independent_verified=True, verifier_id="v1", verdict="VERIFIED"),
        )
        v_result = VerificationResult(
            verdict=VerificationVerdict.VERIFIED,
            verifier_id="auditor-bob",
            verified_at="2026-10-06T00:00:00Z",
            rationale="Valid proof",
        )
        with self.assertRaises(PromotionGateError, msg="非 NEEDS_VALIDATION 发现严禁跨越 PromotionGate"):
            PromotionGate.promote(finding=confirmed_finding, verification_result=v_result)

    def test_03_promotion_gate_strictly_rejects_unapproved_verification(self) -> None:
        """【因果链 11】单一晋级边守门：复核结论为 REJECTED 时坚决拒绝晋升"""
        v_reject = VerificationResult(
            verdict=VerificationVerdict.REJECTED,
            verifier_id="auditor-bob",
            verified_at="2026-10-06T00:00:00Z",
            rationale="Fake breakthrough, not reproduced",
        )
        with self.assertRaises(PromotionGateError):
            PromotionGate.promote(finding=self.finding, verification_result=v_reject)

    def test_04_benchmark_track_a_source_must_call_independent_verifier(self) -> None:
        """【D6/Track-A 审计】断言 test_benchmark_track_a_e2e.py 必须显式调用 IndependentVerifier.verify"""
        benchmark_file = REPO_ROOT / "python/tests/test_benchmark_track_a_e2e.py"
        source = benchmark_file.read_text(encoding="utf-8")
        self.assertIn(
            "independent_verifier.verify(",
            source,
            "RED: test_benchmark_track_a_e2e.py 遗漏了独立复核法官签署，存在伪造自复核历史遗留",
        )

    def test_05_benchmark_track_a_source_must_call_promotion_gate_promote(self) -> None:
        """【D6/Track-A 审计】断言 test_benchmark_track_a_e2e.py 必须通过 PromotionGate.promote() 产生 CONFIRMED"""
        benchmark_file = REPO_ROOT / "python/tests/test_benchmark_track_a_e2e.py"
        source = benchmark_file.read_text(encoding="utf-8")
        self.assertIn(
            "PromotionGate.promote(",
            source,
            "RED: test_benchmark_track_a_e2e.py 手工直接赋值 Verdict.CONFIRMED，违背单一晋级边唯一所有权铁律",
        )
