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

    def test_non_confirmed_finding_is_rejected(self) -> None:
        self.finding.verdict = Verdict.NEEDS_VALIDATION

        result = self.verifier.verify(
            self.finding,
            originator_id="agent-hunter-alpha",
        )

        self.assertEqual(result.verdict, VerificationVerdict.REJECTED)
        self.assertIn(
            "not confirmed",
            result.rationale,
        )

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
