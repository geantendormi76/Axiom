import unittest

from axiom.findings.models import (
    Candidate,
    CandidateFingerprint,
    CanonicalFactors,
    Condition,
    FindingRecord,
    FindingSchemaError,
    FindingSchemaValidator,
    Remediation,
    Severity,
    TraceStep,
    Verdict,
)


class FindingRecordContractTests(unittest.TestCase):
    def setUp(self) -> None:
        self.factors = CanonicalFactors(
            attack_class="authorization",
            boundary="tenant_isolation",
            sink_component="orders_mutation_service",
            missing_control="missing_owner_check",
        )
        self.fingerprint = CandidateFingerprint.from_factors(self.factors)
        self.candidate = Candidate(
            fingerprint=self.fingerprint,
            title="BOLA in Orders Mutation",
            description="Tenant isolation broken",
            claimed_root_cause="Missing owner check",
            endpoint_refs=["POST:/api/orders/cancel"],
            coverage_refs=["COV-ORDERS-01"],
            evidence_refs=["EV-001"],
            trace=[
                TraceStep(
                    step_type="sink",
                    file_path="src/controllers/order.js",
                    line=45,
                    scope="cancel",
                    description="sink call",
                )
            ],
            conditions=[
                Condition(
                    condition_id="COND-01",
                    description="Cross-tenant ID passed",
                )
            ],
        )

    def test_candidate_fingerprint_is_deterministic(self) -> None:
        restored = CandidateFingerprint.from_factors(self.factors)
        self.assertEqual(restored.value, self.fingerprint.value)
        self.assertTrue(restored.value.startswith("fp:authorization:orders_mutation_service:"))

    def test_confirmed_finding_satisfies_schema(self) -> None:
        finding = FindingRecord.from_candidate(
            candidate=self.candidate,
            run_id="RUN-TEST-001",
            verdict=Verdict.CONFIRMED,
            severity=Severity.HIGH,
            root_cause="Missing owner verification before database mutation",
            remediation=Remediation(
                summary="Add auth guard",
                guidance="Verify token subject matches order owner",
            ),
        )

        errors = FindingSchemaValidator.validate(finding.to_dict())

        self.assertEqual(errors, [])
        self.assertEqual(finding.verdict, Verdict.CONFIRMED)
        self.assertEqual(finding.severity, Severity.HIGH)

    def test_needs_validation_rejects_severity(self) -> None:
        finding = FindingRecord.from_candidate(
            candidate=self.candidate,
            run_id="RUN-TEST-001",
            verdict=Verdict.NEEDS_VALIDATION,
            unresolved_blocker="Awaiting dual-token verification",
        )

        payload = finding.to_dict()
        self.assertIsNone(payload["severity"])
        self.assertEqual(FindingSchemaValidator.validate(payload), [])

        payload["severity"] = "HIGH"

        with self.assertRaises(FindingSchemaError):
            FindingSchemaValidator.assert_valid(payload)

    def test_confirmed_requires_evidence_and_trace(self) -> None:
        finding = FindingRecord.from_candidate(
            candidate=self.candidate,
            run_id="RUN-TEST-001",
            verdict=Verdict.CONFIRMED,
            severity=Severity.HIGH,
            root_cause="Missing owner verification",
            evidence_refs=[],
        )

        with self.assertRaises(FindingSchemaError):
            FindingSchemaValidator.assert_valid(finding.to_dict())

    def test_rejected_requires_rejection_reason(self) -> None:
        finding = FindingRecord.from_candidate(
            candidate=self.candidate,
            run_id="RUN-TEST-001",
            verdict=Verdict.REJECTED,
            rejection_reason="Gateway policy blocks the route",
        )

        self.assertEqual(FindingSchemaValidator.validate(finding.to_dict()), [])

        payload = finding.to_dict()
        payload["rejection_reason"] = None

        with self.assertRaises(FindingSchemaError):
            FindingSchemaValidator.assert_valid(payload)

    def test_trace_rejects_absolute_path(self) -> None:
        bad_candidate = Candidate(
            fingerprint=self.fingerprint,
            title="Bad Path",
            description="Absolute trace path",
            claimed_root_cause="Root cause",
            evidence_refs=["EV-001"],
            trace=[
                TraceStep(
                    step_type="sink",
                    file_path="/home/zhz/Axiom/src/order.js",
                    line=10,
                    scope="call",
                    description="step",
                )
            ],
        )

        finding = FindingRecord.from_candidate(
            candidate=bad_candidate,
            run_id="RUN-TEST-001",
            verdict=Verdict.CONFIRMED,
            severity=Severity.HIGH,
            root_cause="Root cause",
        )

        with self.assertRaises(FindingSchemaError):
            FindingSchemaValidator.assert_valid(finding.to_dict())

    def test_serialization_round_trip(self) -> None:
        finding = FindingRecord.from_candidate(
            candidate=self.candidate,
            run_id="RUN-TEST-001",
            verdict=Verdict.CONFIRMED,
            severity=Severity.CRITICAL,
            root_cause="Flaw",
        )

        restored = FindingRecord.from_dict(finding.to_dict())

        self.assertEqual(restored.finding_id, finding.finding_id)
        self.assertEqual(restored.verdict, Verdict.CONFIRMED)
        self.assertEqual(restored.severity, Severity.CRITICAL)


if __name__ == "__main__":
    unittest.main()
