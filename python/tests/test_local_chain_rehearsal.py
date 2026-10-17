# -*- coding: utf-8 -*-
"""
Axiom 本地端到端研究链路演练（Local Chain Rehearsal）

沿真实生产接线，使用确定性本地 fixture（LocalFixtureServer）+ 既有公共契约，
在一轮演练中贯通并判定以下链路：

    Candidate
      → Fresh PoC Verification (verify_candidate_poc + FreshSandboxVerifier)
      → Evidence Confirmation / Receipt (FindingRecord + IndependentVerifier)
      → Evidence/Finding (PromotionGate 单一晋级边)
      → Submission Preparation / Report Projection
        (BountyEligibilityGate 7-问 → BountySubmissionPackage → ReportProjector 8 交付物)

演练覆盖契约要求的四条路径：
  1. 正向路径：合成候选获得明确复现，证据/ceipt 正确关联，报告准备保留所需引用。
  2. 验证失败路径：未复现 → 不得错误晋级为已确认漏洞。
  3. 证据完整性路径：evidence_refs 为空 → PromotionGate 拒绝晋级。
  4. 执行器缺失路径：verifier=None → verify_candidate_poc 返回 BLOCKED（不 crash、不伪装）。

全程不访问公网、不解析 DNS、不向真实目标发包；所有主机名仅作字符串或本地 fixture。
"""

from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
SCRIPTS_DIR = REPO_ROOT / "python" / "scripts"
SRC_DIR = REPO_ROOT / "python" / "packages" / "core" / "src"
for p in (str(SCRIPTS_DIR), str(SRC_DIR)):
    if p not in sys.path:
        sys.path.insert(0, p)

from axiom.ast.models import EndpointIR
from axiom.brain.hypothesis import SecurityInvariant
from axiom.brain.scope import ResearchScope
from axiom.findings.models import (
    Candidate,
    CandidateFingerprint,
    CanonicalFactors,
    CandidateStatus,
    Remediation,
    Severity,
    TraceStep,
    Verdict,
)
from axiom.gates.bounty_eligibility import BountyEligibilityGate, BountyEligibilityStatus
from axiom.gates.verification import IndependentVerifier, PromotionGate
from axiom.reporting.models import BountySubmissionPackage
from axiom.reporting.projector import ReportProjector
from axiom.verifier.candidate_verification import (
    CandidateVerificationStatus,
    verify_candidate_poc,
)
from axiom.verifier.fresh_verifier import FreshSandboxVerifier, PoCSpecification, PoCType
from fixtures.local_server_fixture import LocalFixtureServer


def _factors():
    return CanonicalFactors(
        attack_class="authorization",
        boundary="tenant_isolation",
        sink_component="orders_mutation_service",
        missing_control="missing_owner_check",
    )


def _candidate(endpoint_refs, evidence_refs):
    return Candidate(
        fingerprint=CandidateFingerprint.from_factors(_factors()),
        title="BOLA in Orders Mutation",
        description="Tenant isolation broken",
        claimed_root_cause="Missing owner check",
        endpoint_refs=endpoint_refs,
        evidence_refs=evidence_refs,
        status=CandidateStatus.PROPOSED,
        trace=[TraceStep("sink", "src/controllers/order.js", 45, "cancel", "physical bypass")],
    )


def _invariant():
    return SecurityInvariant(
        invariant_type="auth_boundary",
        statement="Protected route must require authentication headers",
    )


def _verifier():
    scope = ResearchScope(target_domain="127.0.0.1", allowed_methods=["GET", "POST"])
    return FreshSandboxVerifier(scope=scope, timeout_seconds=10)


def _poc(server, path, expected=200):
    return PoCSpecification(
        poc_type=PoCType.CURL,
        method="GET",
        target_url=f"{server.base_url}{path}",
        headers={"Accept": "application/json"},
        payload_bytes=b"",
        expected_status_code=expected,
        expected_markers=["fixture_ready"],
        reproducible_curl=f"curl -s {server.base_url}{path}",
    )


def _confirm_via_production_finding(candidate, v_sign, run_id):
    """复刻生产 run_pipeline 晋级接线：to_finding_record → PromotionGate.promote。"""
    finding = candidate.to_finding_record(
        run_id=run_id,
        poc_code="curl -s http://127.0.0.1/ok",
        verification_summary=v_sign,
    )
    finding.remediation = Remediation(
        summary="Add tenant ownership check on object identifier resolution",
        guidance="Validate request.tenant_id == resource.owner_id before resolving object identifiers",
    )
    return PromotionGate.promote(
        finding=finding,
        verification_result=v_sign,
        severity=Severity.HIGH,
        root_cause="Missing owner check before cancellation mutation",
    )


class LocalChainRehearsalTests(unittest.TestCase):
    # ------------------------------------------------------------------
    # 路径 1：正向路径（全链贯通）
    # ------------------------------------------------------------------
    def test_01_positive_full_chain_to_report_projection(self):
        """【正向路径】合成候选在本地 fixture 上明确复现 → 证据确认 → 独立复核 →
        PromotionGate 晋级 CONFIRMED → BountyEligibilityGate ELIGIBLE →
        BountySubmissionPackage → ReportProjector 8 交付物，引用全程保留。"""
        with LocalFixtureServer() as server:
            candidate = _candidate(endpoint_refs=["GET:/ok"], evidence_refs=["EV-REHEARSAL-001"])
            endpoint = EndpointIR(method="GET", path="/ok", endpoint_id="GET:/ok")
            verifier = _verifier()

            # (a) Candidate → Fresh PoC Verification（明确复现）
            attempt = verify_candidate_poc(
                candidate=candidate,
                poc=_poc(server, "/ok"),
                invariant=_invariant(),
                endpoint=endpoint,
                verifier=verifier,
            )
            self.assertTrue(attempt.is_reproduced, "正向路径应明确复现")
            self.assertEqual(attempt.status, CandidateVerificationStatus.REPRODUCED)
            # 证据关联保留
            self.assertEqual(attempt.evidence_refs, ["EV-REHEARSAL-001"])

            # (b) Evidence Confirmation / Receipt：独立复核法官签署（身份分立）
            judge = IndependentVerifier(verifier_id="rehearsal-judge")
            v_sign = judge.verify(finding_candidate=candidate, originator_id="rehearsal-hunter")

            # (c) Evidence/Finding：单一晋级边跃迁至 CONFIRMED
            confirmed = _confirm_via_production_finding(candidate, v_sign, run_id="RUN-REHEARSAL-001")
            self.assertEqual(confirmed.verdict, Verdict.CONFIRMED)
            self.assertTrue(confirmed.verification.independent_verified)

            # (d) Submission Preparation：7-Question 赏金资格
            scope = ResearchScope(target_domain="127.0.0.1")
            bounty_res = BountyEligibilityGate.evaluate(
                finding=confirmed, scope=scope, known_fingerprints=set()
            )
            self.assertEqual(bounty_res.status, BountyEligibilityStatus.ELIGIBLE)
            self.assertTrue(bounty_res.is_eligible)
            self.assertTrue(bounty_res.checklist.all_passed())

            # (e) 提交包准备
            package = BountySubmissionPackage.compose_from_finding(
                finding=confirmed, endpoint=endpoint, target_scope="127.0.0.1"
            )
            draft = package.render_markdown()
            self.assertIn(confirmed.title, draft)
            self.assertIn("EV-REHEARSAL-001", draft, "提交包须保留真实 evidence_ref")

            # (f) Report Projection：8 交付物落盘且保留引用
            from axiom.reporting.models import CoverageLedger, CoverageStatus, CoverageUnit, RunStatus
            from axiom.reporting.projector import ReportProjector as RP
            run = __import__("axiom.reporting.models", fromlist=["ResearchRun"]).ResearchRun(
                run_id="RUN-REHEARSAL-001", target_root="http://127.0.0.1", scope=scope,
                status=RunStatus.COMPLETED,
            )
            ledger = CoverageLedger(run_id=run.run_id)
            ledger.add_unit(CoverageUnit(
                coverage_id="cov-rehearsal", surface="api", boundary="user-to-system",
                subsystem="orders", attack_class="authorization",
                starting_paths=["/ok"], reviewed_paths=["/ok"],
                status=CoverageStatus.COVERED, weight=1.5,
            ))
            with tempfile.TemporaryDirectory() as tmp_dir:
                files = RP(run=run, ledger=ledger, findings=[confirmed]).project_all(tmp_dir)
                expected = ["findings_json", "sarif_json", "openvex_json", "report_md",
                            "findings_detail_md", "needs_validation_md", "coverage_summary_md",
                            "bounty_submission_md"]
                for k in expected:
                    self.assertIn(k, files)
                    self.assertTrue(files[k].exists())
                    self.assertGreater(files[k].stat().st_size, 0)
                # 引用贯通：SARIF 结果须对应本 finding 指纹
                sarif = json.loads(files["sarif_json"].read_text(encoding="utf-8"))
                result_ids = [r.get("ruleId") for r in sarif["runs"][0].get("results", [])]
                self.assertIn(confirmed.fingerprint, result_ids)

    # ------------------------------------------------------------------
    # 路径 2：验证失败路径（未复现 → 不得晋级）
    # ------------------------------------------------------------------
    def test_02_verification_failure_cannot_promote(self):
        """【验证失败路径】防御生效（403）→ verify_candidate_poc 返回 NOT_REPRODUCED →
        即便强行走 to_finding_record + PromotionGate，也不得产生 CONFIRMED。"""
        with LocalFixtureServer() as server:
            candidate = _candidate(endpoint_refs=["GET:/forbidden"], evidence_refs=["EV-REHEARSAL-002"])
            endpoint = EndpointIR(method="GET", path="/forbidden", endpoint_id="GET:/forbidden")

            attempt = verify_candidate_poc(
                candidate=candidate,
                poc=_poc(server, "/forbidden", expected=200),  # 期望 200，实际 403
                invariant=_invariant(),
                endpoint=endpoint,
                verifier=_verifier(),
            )
            self.assertFalse(attempt.is_reproduced)
            self.assertEqual(attempt.status, CandidateVerificationStatus.NOT_REPRODUCED)
            # 验证器实际运行并返回「防御生效」结果（is_reproduced=False），非伪造、非复现。
            self.assertIsNotNone(attempt.verification)
            self.assertFalse(attempt.verification.is_reproduced)

            # 未复现 → 无独立验证签署 → PromotionGate.is_promotable 为 False
            finding = candidate.to_finding_record(run_id="RUN-REHEARSAL-002")
            self.assertFalse(PromotionGate.is_promotable(finding))

    # ------------------------------------------------------------------
    # 路径 3：证据完整性路径（evidence_refs 为空 → 拒绝晋级）
    # ------------------------------------------------------------------
    def test_03_missing_evidence_refs_blocks_promotion(self):
        """【证据完整性路径】evidence_refs 为空时，即便独立复核已批准，PromotionGate
        仍拒绝晋级（物证不可缺），不得错误确认为已确认漏洞。"""
        finding = _candidate(endpoint_refs=["GET:/ok"], evidence_refs=[]).to_finding_record(
            run_id="RUN-REHEARSAL-003"
        )
        judge = IndependentVerifier(verifier_id="rehearsal-judge-2")
        sign = judge.verify(finding, originator_id="rehearsal-hunter-2")
        errors = PromotionGate.check_promotable(finding)
        self.assertTrue(
            any("Evidence refs cannot be empty" in e for e in errors),
            "evidence_refs 为空时必须被晋级门禁显式拒绝",
        )
        with self.assertRaises(Exception):
            PromotionGate.promote(finding, sign, severity=Severity.HIGH, root_cause="x")

    # ------------------------------------------------------------------
    # 路径 4：执行器缺失路径（verifier=None → BLOCKED）
    # ------------------------------------------------------------------
    def test_04_executor_missing_returns_blocked_not_crash(self):
        """【执行器缺失路径】未注入验证器时，verify_candidate_poc 按契约返回 BLOCKED
        （码 EXECUTOR_MISSING），不抛未处理异常、不伪造复现、不伪装执行成功。"""
        with LocalFixtureServer() as server:
            candidate = _candidate(endpoint_refs=["GET:/ok"], evidence_refs=["EV-REHEARSAL-004"])
            endpoint = EndpointIR(method="GET", path="/ok", endpoint_id="GET:/ok")
            attempt = verify_candidate_poc(
                candidate=candidate,
                poc=_poc(server, "/ok"),
                invariant=_invariant(),
                endpoint=endpoint,
                verifier=None,  # 执行器未接线
            )
            self.assertTrue(attempt.is_blocked)
            self.assertIsNone(attempt.verification)
            self.assertFalse(attempt.is_reproduced)
            self.assertEqual(attempt.blocked_error.code, "EXECUTOR_MISSING")


if __name__ == "__main__":
    unittest.main()
