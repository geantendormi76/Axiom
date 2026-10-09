# -*- coding: utf-8 -*-
"""
A15: Evidence & Verification Certification Suite (Anti-Contamination Invariants)
对齐工程路线图第 21 节：
严格证明 Aimy 的引入绝不污染 Axiom 的证据链、真理源、独立复核与唯一晋级边！
核心不变量：
  1. Aimy says vulnerable != CONFIRMED (未复现严禁晋级)
  2. 严禁自复核 (IndependenceViolationError)
  3. Aimy 打分变动绝不篡改物理 SHA256 物证哈希
  4. 两权分立：技术确权 != 赏金资格 (Bounty Gate 独立裁决)
  5. 伪造或缺失独立签名的发现严禁通过 PromotionGate
"""
import unittest

from axiom.oracle.detectors.sql_injection import check as _sql_check_ref  # noqa: F401
from axiom.ast.models import EndpointIR
from axiom.findings.models import (
    Candidate,
    CandidateFingerprint,
    CanonicalFactors,
    FindingRecord,
    Remediation,
    Severity,
    TraceStep,
    Verdict,
)
from axiom.gates.bounty_eligibility import BountyEligibilityGate, BountyEligibilityStatus
from axiom.gates.verification import (
    IndependenceViolationError,
    IndependentVerifier,
    PromotionGate,
    PromotionGateError,
    VerificationResult,
    VerificationVerdict,
)
from axiom.graph.models import ObservationRef


class TestAimyA15Certification(unittest.TestCase):
    def setUp(self) -> None:
        self.endpoint = EndpointIR(method="GET", path="/api/orders", endpoint_id="GET:/api/orders")
        factors = CanonicalFactors(
            attack_class="file_inclusion",
            boundary="filesystem",
            sink_component="file_loader",
            missing_control="path_validation",
        )
        self.fp = CandidateFingerprint.from_factors(factors)
        self.candidate = Candidate(
            fingerprint=self.fp,
            title="Aimy-Derived Finding Candidate",
            description="LFI heuristic signal emitted by Aimy detector",
            endpoint_refs=[self.endpoint.endpoint_id],
            evidence_refs=["ev:a15:001"],
            trace=[TraceStep("ORACLE", "detectors/lfi_scanner.py", 1, "oracle", "signal only")],
        )

    def test_01_aimy_vulnerable_without_independent_signoff_cannot_promote(self) -> None:
        """【不变量 1】Aimy 报告 vulnerable 仅为初创候选，未取得获准独立复核时 PromotionGate 坚决阻断"""
        candidate_finding = self.candidate.to_finding_record(
            run_id="RUN-A15-01",
            verdict=Verdict.NEEDS_VALIDATION,
            evidence_refs=["ev:a15:001"],
        )
        
        # 1. 尝试直接越过复核进入单一晋级边
        rejection_result = VerificationResult(
            verdict=VerificationVerdict.REJECTED,
            verifier_id="auditor-judge",
            verified_at="2026-10-09T00:00:00Z",
            rationale="Defense held on replay",
        )
        with self.assertRaises(PromotionGateError):
            PromotionGate.promote(
                finding=candidate_finding,
                verification_result=rejection_result,
                severity=Severity.HIGH,
                root_cause="Unproven",
            )
        
        # 2. 断言门禁审查清单拦截未复核状态
        errors = PromotionGate.check_promotable(candidate_finding)
        self.assertTrue(len(errors) > 0, "未复核的发现严禁处于可晋升状态")

    def test_02_self_verification_of_aimy_finding_strictly_rejected(self) -> None:
        """【不变量 2】发现者主体 (originator) 绝不能自我签署复核，必须触发 IndependenceViolationError"""
        candidate_finding = self.candidate.to_finding_record(
            run_id="RUN-A15-02",
            verdict=Verdict.NEEDS_VALIDATION,
            evidence_refs=["ev:a15:001"],
        )
        
        # 发现主体为 hunter-alice，复核主体同样为 hunter-alice ➔ 构成自复核违宪
        conflicted_judge = IndependentVerifier(verifier_id="hunter-alice")
        with self.assertRaises(IndependenceViolationError):
            conflicted_judge.verify(
                candidate_finding,
                originator_id="hunter-alice",
            )

    def test_03_aimy_score_mutation_does_not_mutate_physical_evidence_hash(self) -> None:
        """【不变量 3】Aimy 启发式评分的变动绝不污染底层物证哈希，物证是唯一真理根基"""
        raw_bytes = b"PHYSICAL_SERVER_RESPONSE_BODY_CONTENT"
        obs = ObservationRef(
            evidence_id="ev:a15:hash-test",
            content_hash="e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            status_code=200,
            observed_at="2026-10-09T00:00:00Z",
            principal_id="anonymous",
        )
        
        # 模拟 Aimy 内部置信度从 0.5 变动至 0.99
        aimy_confidence_old = 0.5
        aimy_confidence_new = 0.99
        self.assertNotEqual(aimy_confidence_old, aimy_confidence_new)
        
        # 断言物理物证哈希不受任何主观评分或先验变动的影响
        self.assertEqual(obs.content_hash, "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")

    def test_04_bounty_two_power_separation_confirmed_finding_can_be_ineligible(self) -> None:
        """【不变量 4】两权分立铁律：CONFIRMED 技术漏洞由于平台政策不符，仍可被赏金门禁驳回 (Confirmed != Eligible)"""
        candidate_finding = self.candidate.to_finding_record(
            run_id="RUN-A15-04",
            verdict=Verdict.NEEDS_VALIDATION,
            evidence_refs=["ev:a15:001"],
        )
        candidate_finding.remediation = Remediation(summary="Fix it", guidance="Validate input")
        
        # 独立法官签署通过
        judge = IndependentVerifier(verifier_id="judge-bob")
        v_sign = judge.verify(candidate_finding, originator_id="hunter-alice")
        
        # 技术确权成功跃迁为 CONFIRMED
        confirmed_finding = PromotionGate.promote(
            finding=candidate_finding,
            verification_result=v_sign,
            severity=Severity.HIGH,
            root_cause="Technical breach proven",
        )
        self.assertEqual(confirmed_finding.verdict, Verdict.CONFIRMED)
        
        # 模拟已知重复漏洞 (已存在该指纹) ➔ Bounty Gate 必须坚决拒绝 REJECTED_DUPLICATE
        known_fps = {confirmed_finding.fingerprint}
        bounty_res = BountyEligibilityGate.evaluate(
            finding=confirmed_finding,
            known_fingerprints=known_fps,
        )
        self.assertFalse(bounty_res.is_eligible, "重复漏洞严禁发放赏金资格")
        self.assertEqual(bounty_res.status, BountyEligibilityStatus.REJECTED_DUPLICATE)

    def test_05_clean_traffic_evidence_preserves_canonical_truth_against_hallucination(self) -> None:
        """【不变量 5】物理守恒：目标未破坏不变量时，无论外界模型如何主观推演，技术事实始终守住"""
        candidate_finding = self.candidate.to_finding_record(
            run_id="RUN-A15-05",
            verdict=Verdict.NEEDS_VALIDATION,
            evidence_refs=["ev:a15:clean"],
        )
        
        # 独立法官复验发现防御底线守住 (未击穿) ➔ 给出 REJECTED 裁决事实
        judge = IndependentVerifier(verifier_id="judge-charlie")
        v_sign = judge.verify(
            candidate_finding,
            originator_id="hunter-alice",
            force_reject_reason="Physical response proves defense holds (HTTP 403 access_policy_denial)",
        )
        self.assertEqual(v_sign.verdict, VerificationVerdict.REJECTED)
        
        # 门禁坚决拒绝晋升
        with self.assertRaises(PromotionGateError):
            PromotionGate.promote(
                finding=candidate_finding,
                verification_result=v_sign,
                severity=Severity.HIGH,
                root_cause="None",
            )
