# -*- coding: utf-8 -*-
"""
Axiom Candidate → Fresh PoC 隔离复验最小接线契约测试（Task 34）

严格断言：
1. 合法 Candidate 与匹配 endpoint 能调用现有验证入口，结果保留候选及证据关联；
2. endpoint 与 Candidate.endpoint_refs 不匹配时安全阻断（不调用验证器、不伪造）；
3. 缺少必要证据血缘或 PoC 输入时不伪造验证结果；
4. 未复现 / inconclusive / 验证器失败的结果不能被当作漏洞确认；
5. Candidate 的状态与现有 PromotionGate / FindingSchema 契约保持兼容。

全部复用既有 LocalFixtureServer（确定性本地物理 HTTP 桩）+ FreshSandboxVerifier，
不引入任何真实网络 egress。
"""

from __future__ import annotations

import unittest

from axiom.ast.models import EndpointIR
from axiom.brain.hypothesis import SecurityInvariant
from axiom.findings.models import (
    Candidate,
    CandidateFingerprint,
    CanonicalFactors,
    CandidateStatus,
    FindingSchemaValidator,
    Verdict,
)
from axiom.gates.verification import PromotionGate
from axiom.brain.scope import ResearchScope
from axiom.verifier.candidate_verification import (
    CandidateVerificationError,
    CandidateVerificationStatus,
    verify_candidate_poc,
)
from axiom.verifier.fresh_verifier import (
    FreshSandboxVerifier,
    PoCSpecification,
    PoCType,
)
from fixtures.local_server_fixture import LocalFixtureServer


def _candidate(
    endpoint_refs,
    evidence_refs,
    status=None,
):
    factors = CanonicalFactors(
        attack_class="authorization",
        boundary="tenant_isolation",
        sink_component="orders_mutation_service",
        missing_control="missing_owner_check",
    )
    return Candidate(
        fingerprint=CandidateFingerprint.from_factors(factors),
        title="BOLA in Orders Mutation",
        description="Tenant isolation broken",
        claimed_root_cause="Missing owner check",
        endpoint_refs=endpoint_refs,
        evidence_refs=evidence_refs,
        status=status or CandidateStatus.PROPOSED,
    )


def _auth_invariant():
    return SecurityInvariant(
        invariant_type="auth_boundary",
        statement="Protected route must require authentication headers",
    )


def _verifier(timeout_seconds=10):
    scope = ResearchScope(target_domain="127.0.0.1", allowed_methods=["GET", "POST"])
    return FreshSandboxVerifier(scope=scope, timeout_seconds=timeout_seconds)


class CandidateFreshPocVerificationContractTests(unittest.TestCase):
    def test_valid_candidate_matching_endpoint_preserves_associations(self):
        """【契约 1】合法候选与匹配 endpoint 调用验证入口，保留候选及证据关联。"""
        with LocalFixtureServer() as server:
            candidate = _candidate(
                endpoint_refs=["GET:/ok"],
                evidence_refs=["EV-AST-001", "deadbeef" * 8],
            )
            invariant = _auth_invariant()
            endpoint = EndpointIR(method="GET", path="/ok", endpoint_id="GET:/ok")
            poc = PoCSpecification(
                poc_type=PoCType.CURL,
                method="GET",
                target_url=f"{server.base_url}/ok",
                headers={"Accept": "application/json"},
                payload_bytes=b"",
                expected_status_code=200,
                expected_markers=["fixture_ready"],
                reproducible_curl="curl -s http://127.0.0.1/ok",
            )
            verifier = _verifier()

            attempt = verify_candidate_poc(
                candidate=candidate,
                poc=poc,
                invariant=invariant,
                endpoint=endpoint,
                verifier=verifier,
            )

            # 物理复现确凿击穿。
            self.assertTrue(attempt.is_reproduced)
            self.assertEqual(attempt.status, CandidateVerificationStatus.REPRODUCED)
            # 完整保留候选与证据血缘，不丢失、不伪造。
            self.assertEqual(attempt.candidate_fingerprint, candidate.fingerprint)
            self.assertEqual(attempt.evidence_refs, ["EV-AST-001", "deadbeef" * 8])
            self.assertEqual(attempt.endpoint_refs, ["GET:/ok"])
            # 关联对象只表达验证器实际裁决。
            self.assertEqual(attempt.verification.is_reproduced, True)

    def test_mismatched_endpoint_blocks_safely(self):
        """【契约 2】endpoint 与 Candidate.endpoint_refs 不匹配时安全阻断。"""
        with LocalFixtureServer() as server:
            candidate = _candidate(
                endpoint_refs=["GET:/other"],
                evidence_refs=["EV-AST-001"],
            )
            invariant = _auth_invariant()
            # endpoint_id 与 endpoint_refs 不匹配。
            endpoint = EndpointIR(method="GET", path="/ok", endpoint_id="GET:/ok")
            poc = PoCSpecification(
                poc_type=PoCType.CURL,
                method="GET",
                target_url=f"{server.base_url}/ok",
                payload_bytes=b"",
                expected_status_code=200,
                expected_markers=["fixture_ready"],
            )
            verifier = _verifier()

            attempt = verify_candidate_poc(
                candidate=candidate,
                poc=poc,
                invariant=invariant,
                endpoint=endpoint,
                verifier=verifier,
            )

            self.assertTrue(attempt.is_blocked)
            self.assertIsNone(attempt.verification)
            self.assertIsInstance(attempt.blocked_error, CandidateVerificationError)
            self.assertEqual(attempt.blocked_error.code, "ENDPOINT_MISMATCH")
            # 阻断时仍保留候选与证据血缘。
            self.assertEqual(attempt.candidate_fingerprint, candidate.fingerprint)
            self.assertEqual(attempt.endpoint_refs, ["GET:/other"])

    def test_missing_evidence_lineage_does_not_fabricate(self):
        """【契约 3a】缺少必要证据血缘时不伪造验证结果。"""
        with LocalFixtureServer() as server:
            candidate = _candidate(
                endpoint_refs=["GET:/ok"],
                evidence_refs=[],  # 无证据支撑
            )
            invariant = SecurityInvariant(invariant_type="authorization", statement="x")
            endpoint = EndpointIR(method="GET", path="/ok", endpoint_id="GET:/ok")
            poc = PoCSpecification(
                poc_type=PoCType.CURL,
                method="GET",
                target_url=f"{server.base_url}/ok",
                payload_bytes=b"",
                expected_status_code=200,
                expected_markers=["fixture_ready"],
            )
            verifier = _verifier()

            attempt = verify_candidate_poc(
                candidate=candidate,
                poc=poc,
                invariant=invariant,
                endpoint=endpoint,
                verifier=verifier,
            )

            self.assertTrue(attempt.is_blocked)
            self.assertIsNone(attempt.verification)
            self.assertEqual(attempt.blocked_error.code, "MISSING_EVIDENCE")

    def test_missing_poc_input_does_not_fabricate(self):
        """【契约 3b】缺少 PoC 输入时不伪造验证结果。"""
        with LocalFixtureServer():
            candidate = _candidate(
                endpoint_refs=["GET:/ok"],
                evidence_refs=["EV-AST-001"],
            )
            invariant = SecurityInvariant(invariant_type="authorization", statement="x")
            endpoint = EndpointIR(method="GET", path="/ok", endpoint_id="GET:/ok")
            # 缺失目标 URL（不得伪造 payload / 目标 URL）。
            poc = PoCSpecification(
                poc_type=PoCType.CURL,
                method="GET",
                target_url="",
                payload_bytes=b"",
                expected_status_code=200,
            )
            verifier = _verifier()

            attempt = verify_candidate_poc(
                candidate=candidate,
                poc=poc,
                invariant=invariant,
                endpoint=endpoint,
                verifier=verifier,
            )

            self.assertTrue(attempt.is_blocked)
            self.assertIsNone(attempt.verification)
            self.assertEqual(attempt.blocked_error.code, "MISSING_POC_INPUT")

    def test_not_reproduced_is_not_confirmation(self):
        """【契约 4a】未复现（防御生效）的结果不被当作漏洞确认。"""
        with LocalFixtureServer() as server:
            candidate = _candidate(
                endpoint_refs=["GET:/forbidden"],
                evidence_refs=["EV-AST-001"],
            )
            invariant = _auth_invariant()
            endpoint = EndpointIR(method="GET", path="/forbidden", endpoint_id="GET:/forbidden")
            poc = PoCSpecification(
                poc_type=PoCType.CURL,
                method="GET",
                target_url=f"{server.base_url}/forbidden",
                payload_bytes=b"",
                expected_status_code=200,  # 期望 200，实际 403 -> 未复现
                expected_markers=["fixture_ready"],
            )
            verifier = _verifier()

            attempt = verify_candidate_poc(
                candidate=candidate,
                poc=poc,
                invariant=invariant,
                endpoint=endpoint,
                verifier=verifier,
            )

            self.assertFalse(attempt.is_reproduced)
            self.assertEqual(attempt.status, CandidateVerificationStatus.NOT_REPRODUCED)
            self.assertEqual(attempt.verification.is_reproduced, False)

    def test_inconclusive_is_not_confirmation(self):
        """【契约 4b】验证器失败 / inconclusive 的结果不被当作漏洞确认。"""
        with LocalFixtureServer() as server:
            candidate = _candidate(
                endpoint_refs=["GET:/slow"],
                evidence_refs=["EV-AST-001"],
            )
            invariant = _auth_invariant()
            endpoint = EndpointIR(method="GET", path="/slow", endpoint_id="GET:/slow")
            poc = PoCSpecification(
                poc_type=PoCType.CURL,
                method="GET",
                target_url=f"{server.base_url}/slow?delay=2.5",
                payload_bytes=b"",
                expected_status_code=200,
                expected_markers=["slow_completed"],
            )
            # 短超时：物理发包失败 -> 验证器返回 inconclusive。
            verifier = _verifier(timeout_seconds=1)

            attempt = verify_candidate_poc(
                candidate=candidate,
                poc=poc,
                invariant=invariant,
                endpoint=endpoint,
                verifier=verifier,
            )

            self.assertFalse(attempt.is_reproduced)
            self.assertEqual(attempt.status, CandidateVerificationStatus.INCONCLUSIVE)

    def test_missing_verifier_blocks_safely_without_crash(self):
        """【契约 6】执行器缺失路径：未注入验证器时 Fail-Closed 返回 BLOCKED，
        绝不抛未处理异常、绝不把准备状态伪装成执行成功、绝不伪造复现。
        """
        with LocalFixtureServer() as server:
            candidate = _candidate(
                endpoint_refs=["GET:/ok"],
                evidence_refs=["EV-AST-001"],
            )
            invariant = _auth_invariant()
            endpoint = EndpointIR(method="GET", path="/ok", endpoint_id="GET:/ok")
            poc = PoCSpecification(
                poc_type=PoCType.CURL,
                method="GET",
                target_url=f"{server.base_url}/ok",
                payload_bytes=b"",
                expected_status_code=200,
                expected_markers=["fixture_ready"],
            )

            # verifier=None（执行器未接线）：不得进入真实物理复放，不得 crash。
            attempt = verify_candidate_poc(
                candidate=candidate,
                poc=poc,
                invariant=invariant,
                endpoint=endpoint,
                verifier=None,
            )

            self.assertTrue(attempt.is_blocked)
            self.assertIsNone(attempt.verification)
            self.assertFalse(attempt.is_reproduced)
            self.assertIsInstance(attempt.blocked_error, CandidateVerificationError)
            self.assertEqual(attempt.blocked_error.code, "EXECUTOR_MISSING")
            # 完整血缘保留，未伪造。
            self.assertEqual(attempt.candidate_fingerprint, candidate.fingerprint)
            self.assertEqual(attempt.evidence_refs, ["EV-AST-001"])

    def test_candidate_status_compatible_with_promotion_gate_and_schema(self):
        """【契约 5】验证后 Candidate 状态与 PromotionGate / FindingSchema 保持兼容。"""
        with LocalFixtureServer() as server:
            candidate = _candidate(
                endpoint_refs=["GET:/ok"],
                evidence_refs=["EV-AST-001", "deadbeef" * 8],
            )
            invariant = _auth_invariant()
            endpoint = EndpointIR(method="GET", path="/ok", endpoint_id="GET:/ok")
            poc = PoCSpecification(
                poc_type=PoCType.CURL,
                method="GET",
                target_url=f"{server.base_url}/ok",
                payload_bytes=b"",
                expected_status_code=200,
                expected_markers=["fixture_ready"],
            )
            verifier = _verifier()

            attempt = verify_candidate_poc(
                candidate=candidate,
                poc=poc,
                invariant=invariant,
                endpoint=endpoint,
                verifier=verifier,
            )

            # 关联对象只表达验证裁决（即便复现确凿），不触碰 Candidate.status。
            self.assertTrue(attempt.is_reproduced)
            self.assertEqual(candidate.status.value, "proposed")
            # 即便复现确凿，候选仍停留在 NEEDS_VALIDATION，未升级为已确认 Finding。
            finding = candidate.to_finding_record(run_id="RUN-VALIDATE")
            self.assertEqual(finding.verdict, Verdict.NEEDS_VALIDATION)
            self.assertIsNone(finding.severity)
            finding.unresolved_blocker = "Pending independent fresh verification of object-level authorization"
            errors = FindingSchemaValidator.validate(finding.to_dict())
            self.assertEqual(errors, [])
            # PromotionGate 契约：无独立验证摘要 -> 不可晋级。
            self.assertFalse(PromotionGate.is_promotable(finding))


if __name__ == "__main__":
    unittest.main()
