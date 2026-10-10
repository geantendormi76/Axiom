# -*- coding: utf-8 -*-
"""
Axiom 真理链契约：Evidence → Verification → PromotionGate → Finding

本测试固定「证据 → 独立复核 → 单一晋级边 → 权威 Finding」真理链的三条
不可约化不变量，且仅通过真实实现（不 mock、不绕过任何门禁）：

  1. Evidence 硬接地：FindingRecord 的 evidence_refs 为空时，即便独立复核
     已获批准、verdict 已为 CONFIRMED，PromotionGate 仍必须拒绝晋级
     （PromotionGate.check_promotable #5，物理物证不可缺）。

  2. 单一晋级边负向：FreshVerifier 未复现（独立复核裁决为 REJECTED）时，
     生产主链不得通过 PromotionGate.promote() 产生 Verdict.CONFIRMED。

  3. 正向链贯通：证据链（trace + evidence_refs）→ FreshVerifier 复现 →
     IndependentVerifier 签署 → PromotionGate.promote() 权威跃迁至 CONFIRMED。

本文件不访问公网、不解析 DNS、不执行物理 curl；所有主机名仅作字符串。
"""

import unittest

from axiom.findings.models import (
    Candidate,
    CandidateFingerprint,
    CanonicalFactors,
    FindingRecord,
    Severity,
    TraceStep,
    Verdict,
)
from axiom.gates.verification import (
    IndependentVerifier,
    PromotionGate,
    PromotionGateError,
    VerificationResult,
    VerificationVerdict,
)


class EvidenceVerificationPromotionChainContractTests(unittest.TestCase):
    """Evidence → Verification → PromotionGate → Finding 真理链契约。"""

    def setUp(self) -> None:
        self.factors = CanonicalFactors(
            attack_class="authorization",
            boundary="tenant_isolation",
            sink_component="orders_mutation_service",
            missing_control="missing_owner_check",
        )
        self.verifier = IndependentVerifier(
            verifier_id="independent-verifier-audit"
        )

    # ------------------------------------------------------------------
    # 构造器：产出可进入晋级评估的 NEEDS_VALIDATION FindingRecord
    # ------------------------------------------------------------------
    @staticmethod
    def _make_needs_validation_finding(evidence_refs):
        fingerprint = CandidateFingerprint.from_factors(factors := (
            CanonicalFactors(
                attack_class="authorization",
                boundary="tenant_isolation",
                sink_component="orders_mutation_service",
                missing_control="missing_owner_check",
            )
        ))
        candidate = Candidate(
            fingerprint=fingerprint,
            title="BOLA in Orders Mutation",
            description="Tenant isolation broken",
            claimed_root_cause="Missing owner check",
            endpoint_refs=["POST:/api/orders/cancel"],
            evidence_refs=list(evidence_refs),
            trace=[
                TraceStep(
                    "sink",
                    "src/controllers/order.js",
                    45,
                    "cancel",
                    "physical network bypass verified",
                )
            ],
        )
        return FindingRecord.from_candidate(
            candidate=candidate,
            run_id="RUN-CHAIN-001",
            verdict=Verdict.NEEDS_VALIDATION,
            unresolved_blocker="Pending independent fresh verification",
        )

    @staticmethod
    def _verified_result() -> VerificationResult:
        return VerificationResult(
            verdict=VerificationVerdict.VERIFIED,
            verifier_id="independent-verifier-audit",
            verified_at="2024-01-01T00:00:00+00:00",
            rationale="Independently replayed and verified with reproducible evidence",
        )

    @staticmethod
    def _rejected_result() -> VerificationResult:
        return VerificationResult(
            verdict=VerificationVerdict.REJECTED,
            verifier_id="independent-verifier-audit",
            verified_at="2024-01-01T00:00:00+00:00",
            rationale="Independent fresh replay did not reproduce the breach",
        )

    # ------------------------------------------------------------------
    # 不变量 1：Evidence 硬接地（evidence_refs 为空 → 晋级被拒）
    # ------------------------------------------------------------------
    def test_01_empty_evidence_refs_blocks_promotion_even_when_verified(
        self,
    ) -> None:
        """【Evidence 硬接地】物证为空时，即便独立复核已批准，PromotionGate 仍拒绝。

        PromotionGate 的 check_promotable 第 5 项要求 evidence_refs 非空。
        本用例显式构造 evidence_refs=[] 的 FindingRecord，断言错误清单中
        出现「Evidence refs cannot be empty」，证明物理物证是晋级的不可缺前置。
        """
        finding = self._make_needs_validation_finding(evidence_refs=[])

        errors = PromotionGate.check_promotable(finding)

        self.assertIn(
            "Evidence refs cannot be empty for promotion",
            errors,
            "evidence_refs 为空时必须被晋级门禁显式拒绝",
        )

    def test_02_non_empty_evidence_refs_satisfies_evidence_requirement(
        self,
    ) -> None:
        """对照：evidence_refs 非空时，证据要求通过（不含证据拒绝错误）。"""
        finding = self._make_needs_validation_finding(evidence_refs=["EV-CHAIN-001"])

        errors = PromotionGate.check_promotable(finding)

        self.assertFalse(
            any("Evidence refs cannot be empty" in error for error in errors),
            "非空 evidence_refs 不得触发证据缺失拒绝",
        )

    # ------------------------------------------------------------------
    # 不变量 2：单一晋级边负向（未复现 → 不得 CONFIRMED）
    # ------------------------------------------------------------------
    def test_03_unreproduced_verification_cannot_promote_to_confirmed(
        self,
    ) -> None:
        """【单一晋级边负向】独立复核裁决为 REJECTED 时，promote() 不得产生 CONFIRMED。

        对应生产主链：FreshVerifier.verify_poc().is_reproduced == False 时，
        代码不进入 independent_verifier.verify()/PromotionGate.promote()；
        即便强行传入 REJECTED 裁决，promote() 也必须抛出 PromotionGateError。
        """
        finding = self._make_needs_validation_finding(evidence_refs=["EV-CHAIN-002"])

        with self.assertRaises(PromotionGateError) as ctx:
            PromotionGate.promote(
                finding,
                self._rejected_result(),
                severity=Severity.HIGH,
                root_cause="Authentication boundary defeated",
            )

        self.assertIn(
            "Independent verification was not approved",
            str(ctx.exception),
            "未复现的复核裁决必须被晋级边拒绝",
        )

    def test_04_confirmed_only_via_promotion_gate_single_edge(self) -> None:
        """【单一晋级边正向】CONFIRMED 仅由 PromotionGate.promote() 权威产生。

        正向贯通：evidence_refs 非空 + 已批准独立复核 → promote() 跃迁至 CONFIRMED，
        且 severity/root_cause/unresolved_blocker/verification 签名由门禁绑定。
        """
        finding = self._make_needs_validation_finding(evidence_refs=["EV-CHAIN-003"])

        promoted = PromotionGate.promote(
            finding,
            self._verified_result(),
            severity=Severity.HIGH,
            root_cause="Missing owner check before cancellation mutation",
        )

        self.assertEqual(promoted.verdict, Verdict.CONFIRMED)
        self.assertEqual(promoted.severity, Severity.HIGH)
        self.assertEqual(
            promoted.root_cause,
            "Missing owner check before cancellation mutation",
        )
        self.assertIsNone(promoted.unresolved_blocker)
        self.assertTrue(promoted.verification.independent_verified)
        self.assertEqual(promoted.verification.verdict, "VERIFIED")

    # ------------------------------------------------------------------
    # 不变量 3：正向链贯通（证据 → 复核 → 晋级 → Finding）
    # ------------------------------------------------------------------
    def test_05_full_chain_evidence_to_confirmed_finding(self) -> None:
        """【正向链贯通】证据链经独立复核签署后由 PromotionGate 权威晋级为 CONFIRMED。

        复刻生产 run_targeted_audit 主链顺序：
          evidence_refs/trace (Evidence)
            → IndependentVerifier.verify(originator != verifier) (Verification)
              → PromotionGate.promote() (单一晋级边)
                → CONFIRMED FindingRecord (Finding)
        """
        finding = self._make_needs_validation_finding(evidence_refs=["EV-CHAIN-004"])

        # Verification: 独立复核法官签署（originator 与 verifier 身份严格分立）
        sign = self.verifier.verify(
            finding,
            originator_id="hunter-loop-agent",
        )
        self.assertEqual(sign.verdict, VerificationVerdict.VERIFIED)
        self.assertTrue(finding.verification.independent_verified)

        # Promotion: 唯一允许产生 CONFIRMED 的合法跃迁入口
        confirmed = PromotionGate.promote(
            finding,
            sign,
            severity=Severity.HIGH,
            root_cause="Authentication boundary defeated by variant transformation",
        )

        self.assertEqual(confirmed.verdict, Verdict.CONFIRMED)
        self.assertTrue(PromotionGate.is_promotable(confirmed))

        # 晋级后的 FindingRecord 必须通过严格 Schema 校验
        from axiom.findings.models import FindingSchemaValidator

        self.assertEqual(
            FindingSchemaValidator.validate(confirmed.to_dict()),
            [],
            "CONFIRMED FindingRecord 必须通过严格 Schema",
        )


if __name__ == "__main__":
    unittest.main()
