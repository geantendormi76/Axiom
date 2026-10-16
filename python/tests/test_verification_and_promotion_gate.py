import unittest

from axiom.findings.models import (
    Candidate,
    CandidateFingerprint,
    CanonicalFactors,
    Condition,
    FindingRecord,
    Remediation,
    Severity,
    TraceStep,
    Verdict,
)
from axiom.gates.verification import (
    IndependenceViolationError,
    IndependentVerifier,
    PromotionGate,
    PromotionGateError,
    VerificationResult,
    VerificationVerdict,
)


class VerificationAndPromotionGateTests(unittest.TestCase):
    def setUp(self) -> None:
        factors = CanonicalFactors(
            attack_class="authorization",
            boundary="tenant_isolation",
            sink_component="orders_mutation_service",
            missing_control="missing_owner_check",
        )
        fingerprint = CandidateFingerprint.from_factors(factors)

        candidate = Candidate(
            fingerprint=fingerprint,
            title="BOLA in Orders Mutation",
            description="Tenant isolation broken",
            claimed_root_cause="Missing owner check",
            endpoint_refs=["POST:/api/orders/cancel"],
            coverage_refs=["COV-ORDERS-01"],
            evidence_refs=["EV-001"],
            trace=[
                TraceStep(
                    "sink",
                    "src/controllers/order.js",
                    45,
                    "cancel",
                    "sink call",
                )
            ],
            conditions=[
                Condition(
                    "COND-01",
                    "Cross-tenant ID passed",
                )
            ],
        )

        self.finding = FindingRecord.from_candidate(
            candidate=candidate,
            run_id="RUN-TEST-001",
            verdict=Verdict.CONFIRMED,
            severity=Severity.HIGH,
            root_cause="Missing owner check before cancellation mutation",
            remediation=Remediation(
                "Verify ownership",
                "Check current user ID matches order.user_id",
            ),
        )
        self.verifier = IndependentVerifier(
            verifier_id="verifier-fresh-context-01"
        )

    def test_self_verification_is_rejected(self) -> None:
        with self.assertRaises(IndependenceViolationError) as ctx:
            self.verifier.verify(
                self.finding,
                originator_id="verifier-fresh-context-01",
            )

        self.assertIn("Self-verification rejected", str(ctx.exception))

    def test_missing_originator_is_rejected(self) -> None:
        # Fail-Closed：None / 空串 / 纯空白 / 占位标识均须拒绝独立复核。
        for bad_id in (None, "", "   ", "unknown-originator"):
            with self.assertRaises(IndependenceViolationError) as ctx:
                self.verifier.verify(
                    self.finding,
                    originator_id=bad_id,
                )
            self.assertTrue(
                "fail-closed" in str(ctx.exception).lower()
                or "placeholder" in str(ctx.exception).lower()
                or "self-verification" in str(ctx.exception).lower(),
                f"unexpected rejection reason for originator_id={bad_id!r}: {ctx.exception}",
            )

    def test_self_verification_rejected_after_strip(self) -> None:
        # 去除首尾空白后仍与 verifier_id 相同 -> 自我复核拒绝，不得绕过。
        verifier = IndependentVerifier(verifier_id="verifier-fresh-context-01")
        with self.assertRaises(IndependenceViolationError) as ctx:
            verifier.verify(self.finding, originator_id="  verifier-fresh-context-01  ")
        self.assertIn("Self-verification rejected", str(ctx.exception))

    def test_independent_verifier_confirms_valid_finding(self) -> None:
        result = self.verifier.verify(
            self.finding,
            originator_id="agent-hunter-alpha",
        )

        self.assertEqual(result.verdict, VerificationVerdict.VERIFIED)
        self.assertTrue(self.finding.verification.independent_verified)
        self.assertEqual(
            self.finding.verification.verifier_id,
            "verifier-fresh-context-01",
        )
        self.assertEqual(
            self.finding.verification.verdict,
            "VERIFIED",
        )

    def test_independent_verifier_can_correct_fields(self) -> None:
        result = self.verifier.verify(
            self.finding,
            originator_id="agent-hunter-alpha",
            corrections={"severity": Severity.CRITICAL},
        )

        self.assertEqual(result.verdict, VerificationVerdict.CORRECTED)
        self.assertEqual(self.finding.severity, Severity.CRITICAL)
        self.assertEqual(
            self.finding.verification.verdict,
            "CORRECTED",
        )

    def test_force_reject_records_rejected_verification(self) -> None:
        result = self.verifier.verify(
            self.finding,
            originator_id="agent-hunter-alpha",
            force_reject_reason="Independent replay did not reproduce.",
        )

        self.assertEqual(result.verdict, VerificationVerdict.REJECTED)
        self.assertTrue(self.finding.verification.independent_verified)
        self.assertEqual(
            self.finding.verification.verdict,
            "REJECTED",
        )

    def test_rejected_finding_is_rejected_by_independent_verifier(self) -> None:
        # 新语义: verify() 仅对已显式标记为 REJECTED 的发现拒绝；
        # NEEDS_VALIDATION (待晋级) 与 CONFIRMED 均可进入事实核验。
        self.finding.verdict = Verdict.REJECTED

        result = self.verifier.verify(
            self.finding,
            originator_id="agent-hunter-alpha",
        )

        self.assertEqual(result.verdict, VerificationVerdict.REJECTED)
        self.assertIn(
            "cannot be independently verified",
            result.rationale,
        )

    def _make_needs_validation_finding(self) -> FindingRecord:
        factors = CanonicalFactors(
            attack_class="authorization",
            boundary="tenant_isolation",
            sink_component="orders_mutation_service",
            missing_control="missing_owner_check",
        )
        candidate = Candidate(
            fingerprint=CandidateFingerprint.from_factors(factors),
            title="BOLA in Orders Mutation",
            description="Tenant isolation broken",
            claimed_root_cause="Missing owner check",
            endpoint_refs=["POST:/api/orders/cancel"],
            evidence_refs=["EV-PROMOTE-001"],
            trace=[TraceStep("sink", "src/controllers/order.js", 45, "cancel", "sink")],
        )
        return FindingRecord.from_candidate(
            candidate=candidate,
            run_id="RUN-PROMOTE-001",
            verdict=Verdict.NEEDS_VALIDATION,
        )

    @staticmethod
    def _verified_result() -> VerificationResult:
        return VerificationResult(
            verdict=VerificationVerdict.VERIFIED,
            verifier_id="independent-verifier-audit",
            verified_at="2024-01-01T00:00:00+00:00",
            rationale="Independently replayed and verified with reproducible evidence",
        )

    def test_promote_transitions_needs_validation_to_confirmed(self) -> None:
        finding = self._make_needs_validation_finding()
        result = PromotionGate.promote(
            finding,
            self._verified_result(),
            severity=Severity.HIGH,
            root_cause="Missing owner check before cancellation mutation",
        )
        self.assertEqual(result.verdict, Verdict.CONFIRMED)
        self.assertEqual(result.severity, Severity.HIGH)
        self.assertEqual(result.root_cause, "Missing owner check before cancellation mutation")
        self.assertIsNone(result.unresolved_blocker)
        self.assertTrue(result.verification.independent_verified)
        self.assertEqual(
            result.verification.verifier_id, "independent-verifier-audit"
        )
        self.assertEqual(result.verification.verdict, "VERIFIED")

    def test_promote_inherits_severity_and_root_cause(self) -> None:
        finding = self._make_needs_validation_finding()
        finding.severity = Severity.CRITICAL
        finding.root_cause = "inherited root cause"
        result = PromotionGate.promote(finding, self._verified_result())
        self.assertEqual(result.verdict, Verdict.CONFIRMED)
        self.assertEqual(result.severity, Severity.CRITICAL)
        self.assertEqual(result.root_cause, "inherited root cause")

    def test_promote_rejects_non_needs_validation(self) -> None:
        finding = self._make_needs_validation_finding()
        finding.verdict = Verdict.REJECTED
        with self.assertRaises(PromotionGateError) as ctx:
            PromotionGate.promote(
                finding,
                self._verified_result(),
                severity=Severity.HIGH,
                root_cause="rc",
            )
        self.assertIn("NEEDS_VALIDATION", str(ctx.exception))

    def test_promote_rejects_unapproved_verification(self) -> None:
        finding = self._make_needs_validation_finding()
        rejection = VerificationResult(
            verdict=VerificationVerdict.REJECTED,
            verifier_id="independent-verifier-audit",
            verified_at="2024-01-01T00:00:00+00:00",
            rationale="Independent replay did not reproduce.",
        )
        with self.assertRaises(PromotionGateError) as ctx:
            PromotionGate.promote(
                finding,
                rejection,
                severity=Severity.HIGH,
                root_cause="rc",
            )
        self.assertIn("Independent verification was not approved", str(ctx.exception))

    def test_promote_rejects_missing_severity(self) -> None:
        # NEEDS_VALIDATION 发现的 severity 默认 None, 未透传则拒绝
        finding = self._make_needs_validation_finding()
        with self.assertRaises(PromotionGateError) as ctx:
            PromotionGate.promote(finding, self._verified_result())
        self.assertIn("Severity must be defined", str(ctx.exception))

    def test_promote_rejects_missing_root_cause(self) -> None:
        finding = self._make_needs_validation_finding()
        finding.root_cause = None
        with self.assertRaises(PromotionGateError) as ctx:
            PromotionGate.promote(
                finding,
                self._verified_result(),
                severity=Severity.HIGH,
            )
        self.assertIn("Root cause must be defined", str(ctx.exception))

    def test_missing_grounding_is_rejected(self) -> None:
        self.finding.trace = []

        result = self.verifier.verify(
            self.finding,
            originator_id="agent-hunter-alpha",
        )

        self.assertEqual(result.verdict, VerificationVerdict.REJECTED)
        self.assertIn(
            "Factual grounding missing",
            result.rationale,
        )

    def test_promotion_gate_blocks_without_independent_verification(self) -> None:
        errors = PromotionGate.check_promotable(self.finding)

        self.assertIn(
            "Independent verification not performed",
            errors,
        )
        self.assertFalse(PromotionGate.is_promotable(self.finding))

        with self.assertRaises(PromotionGateError):
            PromotionGate.assert_promotable(self.finding)

    def test_promotion_gate_blocks_unapproved_verification(self) -> None:
        self.finding.verification.independent_verified = True
        self.finding.verification.verdict = "REJECTED"

        errors = PromotionGate.check_promotable(self.finding)

        self.assertTrue(
            any(
                "Independent verification was not approved" in error
                for error in errors
            )
        )

    def test_promotion_gate_blocks_unresolved_finding(self) -> None:
        self.finding.unresolved_blocker = "missing replay artifact"

        verifier = IndependentVerifier(
            verifier_id="verifier-fresh-context-01"
        )
        verifier.verify(
            self.finding,
            originator_id="agent-hunter-alpha",
        )

        errors = PromotionGate.check_promotable(self.finding)

        self.assertIn(
            "Unresolved blocker present: missing replay artifact",
            errors,
        )

    def test_verified_finding_passes_promotion_gate(self) -> None:
        self.verifier.verify(
            self.finding,
            originator_id="agent-hunter-alpha",
        )

        self.assertEqual(
            PromotionGate.check_promotable(self.finding),
            [],
        )
        self.assertTrue(
            PromotionGate.is_promotable(self.finding)
        )

        PromotionGate.assert_promotable(self.finding)


if __name__ == "__main__":
    unittest.main()
