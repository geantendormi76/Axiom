# -*- coding: utf-8 -*-
"""
Axiom Stage 10: verified finding → BountySubmissionPackage 装配契约测试（Task 35）

覆盖：候选验证结果经 Task 34 真实验证入口（verify_candidate_poc）关联原 Candidate，
再经 PromotionGate / BountyEligibilityGate 门禁，最终装配为人工可审的
BountySubmissionPackage。全部复用真实接口与既有门禁，不复制实现、不引入第二验证器 /
证据库 / 晋级门 / 提交引擎；不触发外部 bounty 提交，不修改 Candidate 状态以伪造晋级。

断言要点：
- 全部前置条件满足 → 生成完整可追溯提交包；
- 未复现 / INCONCLUSIVE → 不打包为已确认；
- 缺失 evidence_refs / provenance / 验证依据 → 无合格提交包；
- 门禁拒绝保留阻断原因；
- 正确的 Finding / PoC / 验证↔evidence_id / SHA-256 关联；
- 不触发外部 bounty 提交，不修改 Candidate 状态以伪造晋级。
"""
import unittest

from axiom.ast.models import EndpointIR
from axiom.brain.identity import AuthPrincipal
from axiom.brain.scope import ResearchScope
from axiom.findings.models import (
    Candidate,
    CandidateFingerprint,
    CandidateStatus,
    CanonicalFactors,
    Remediation,
    Severity,
    TraceStep,
    Verdict,
)
from axiom.gates.bounty_eligibility import BountyEligibilityGate
from axiom.gates.verification import IndependentVerifier, PromotionGate
from axiom.oracle.invariant import SecurityInvariant
from axiom.reporting.models import BountySubmissionPackage
from axiom.verifier.candidate_verification import verify_candidate_poc
from axiom.verifier.fresh_verifier import FreshSandboxVerifier, PoCSpecification, PoCType

from fixtures.local_server_fixture import LocalFixtureServer


def _candidate(endpoint_id="GET:/ok", evidence_refs=None, status=CandidateStatus.VALIDATING):
    """构造一条带完整 fingerprint / evidence_refs / endpoint_refs / trace 的真实 Candidate。"""
    fp = CandidateFingerprint.from_factors(CanonicalFactors(
        attack_class="authorization",
        boundary="auth_boundary",
        sink_component=endpoint_id,
        missing_control="missing_access_control",
    ))
    return Candidate(
        fingerprint=fp,
        title=f"Access Control Bypass on {endpoint_id}",
        description="Automated probe breached security boundary via variant transformation",
        claimed_root_cause="Authentication boundary defeated by variant transformation",
        endpoint_refs=[endpoint_id],
        evidence_refs=evidence_refs if evidence_refs is not None else ["EV-ASSEMBLE-01"],
        trace=[TraceStep(
            step_type="sink",
            file_path="server.py",
            line=42,
            scope="handler",
            description="Physical network bypass verified",
        )],
        status=status,
    )


def _auth_invariant():
    return SecurityInvariant(
        invariant_type="auth_boundary",
        statement="Protected route must require authentication headers",
    )


def _verifier(timeout_seconds=10):
    scope = ResearchScope(target_domain="127.0.0.1", allowed_methods=["GET", "POST"])
    return FreshSandboxVerifier(scope=scope, timeout_seconds=timeout_seconds)


def _endpoint(method="GET", path="/ok", endpoint_id=None):
    return EndpointIR(method=method, path=path, endpoint_id=endpoint_id or f"{method}:{path}")


def _assemble(candidate, poc, invariant, endpoint, verifier, scope):
    """Mirrors production wiring in run_targeted_audit.run_pipeline:

    Candidate -> verify_candidate_poc() (Task 34) -> PromotionGate ->
    BountyEligibilityGate -> BountySubmissionPackage.compose_from_finding.

    The independent judge is a distinct IndependentVerifier instance (originator_id
    != verifier), matching production. Returns (attempt, finding, bounty_result,
    package). When the candidate is not reproduced / blocked, (finding, bounty_result,
    package) are all None and the Candidate is left untouched (no fake promotion).
    """
    attempt = verify_candidate_poc(
        candidate=candidate, poc=poc, invariant=invariant, endpoint=endpoint, verifier=verifier,
    )
    if not attempt.is_reproduced:
        return attempt, None, None, None

    # 独立复核法官签署因果事实 (originator 与 verifier 身份严格分立)
    independent_verifier = IndependentVerifier(verifier_id="independent-verifier-assembly")
    v_sign = independent_verifier.verify(
        finding_candidate=candidate, originator_id="hunter-loop-agent",
    )
    # 由 Candidate 生成 NEEDS_VALIDATION Finding，携带独立验证依据
    finding = candidate.to_finding_record(
        run_id="RUN-ASSEMBLE", poc_code=poc.reproducible_curl, verification_summary=v_sign,
    )
    # 单一晋级边：唯一允许产生 CONFIRMED 的合法跃迁入口
    finding = PromotionGate.promote(
        finding=finding, verification_result=v_sign, severity=Severity.HIGH,
        root_cause="Authentication boundary defeated by variant transformation",
    )
    # 完整确认发现需携带修复指引，供赏金资格核验 (7-Question Q7)。
    finding.remediation = Remediation(
        summary="Add tenant ownership check on object identifier resolution",
        guidance="Validate request.tenant_id == resource.owner_id before resolving object identifiers",
    )
    bounty_result = BountyEligibilityGate.evaluate(
        finding=finding, scope=scope, known_fingerprints=set(),
    )
    package = BountySubmissionPackage.compose_from_finding(
        finding=finding, endpoint=endpoint, target_scope=scope.target_domain,
        attacker_principal=AuthPrincipal(principal_id="attacker-01", role="authenticated_user", tenant_id="tenant-attacker"),
        victim_principal=AuthPrincipal(principal_id="principal-01", role="authenticated_user", tenant_id="tenant-victim"),
    )
    return attempt, finding, bounty_result, package


class BountySubmissionPackageAssemblyContractTests(unittest.TestCase):
    def test_all_preconditions_met_produces_complete_traceable_package(self) -> None:
        """【契约 1】全部前置条件满足 → 生成完整可追溯提交包（非伪造）。"""
        with LocalFixtureServer() as server:
            candidate = _candidate(evidence_refs=["EV-ASSEMBLE-01"])
            endpoint = _endpoint(method="GET", path="/ok", endpoint_id="GET:/ok")
            poc = PoCSpecification(
                poc_type=PoCType.CURL, method="GET", target_url=f"{server.base_url}/ok",
                headers={"Accept": "application/json"}, payload_bytes=b"",
                expected_status_code=200, expected_markers=["fixture_ready"],
                reproducible_curl=f"curl -s -i -X GET '{server.base_url}/ok'",
            )
            scope = ResearchScope(target_domain="127.0.0.1", allowed_methods=["GET", "POST"])

            attempt, finding, bounty_result, package = _assemble(
                candidate, poc, _auth_invariant(), endpoint, _verifier(), scope,
            )

            # 完整可追溯：独立验证 + 晋级 + 赏金资格全部放行。
            self.assertIsNotNone(finding)
            self.assertIsNotNone(package)
            self.assertIsInstance(package, BountySubmissionPackage)
            self.assertEqual(finding.verdict, Verdict.CONFIRMED)
            self.assertTrue(bounty_result.is_eligible)
            # 提交包字段完整、可追溯。
            self.assertIn("Access Control Bypass", package.title)
            self.assertEqual(package.severity, "HIGH")
            self.assertEqual(package.endpoint, "/ok")
            self.assertEqual(package.asset, "GET:/ok")
            self.assertEqual(package.attack_class, "authorization")
            self.assertIn("Authentication boundary defeated", package.root_cause)
            self.assertIn("EV-ASSEMBLE-01", package.evidence_summary)
            self.assertTrue(package.trace)

    def test_not_reproduced_is_not_packaged_as_confirmed(self) -> None:
        """【契约 2】未复现（防御生效）→ 不打包为已确认 Finding。"""
        with LocalFixtureServer() as server:
            candidate = _candidate("GET:/forbidden", evidence_refs=["EV-ASSEMBLE-01"])
            endpoint = _endpoint(method="GET", path="/forbidden", endpoint_id="GET:/forbidden")
            poc = PoCSpecification(
                poc_type=PoCType.CURL, method="GET", target_url=f"{server.base_url}/forbidden",
                payload_bytes=b"", expected_status_code=200, expected_markers=["fixture_ready"],
            )
            scope = ResearchScope(target_domain="127.0.0.1", allowed_methods=["GET", "POST"])

            attempt, finding, bounty_result, package = _assemble(
                candidate, poc, _auth_invariant(), endpoint, _verifier(), scope,
            )

            self.assertFalse(attempt.is_reproduced)
            self.assertEqual(attempt.status.value, "not_reproduced")
            self.assertIsNone(finding)
            self.assertIsNone(package)

    def test_inconclusive_is_not_packaged_as_confirmed(self) -> None:
        """【契约 3】INCONCLUSIVE（物理发包失败）→ 不打包为已确认。"""
        with LocalFixtureServer() as server:
            candidate = _candidate("GET:/slow", evidence_refs=["EV-ASSEMBLE-01"])
            endpoint = _endpoint(method="GET", path="/slow", endpoint_id="GET:/slow")
            poc = PoCSpecification(
                poc_type=PoCType.CURL, method="GET", target_url=f"{server.base_url}/slow?delay=2.5",
                payload_bytes=b"", expected_status_code=200, expected_markers=["slow_completed"],
            )
            scope = ResearchScope(target_domain="127.0.0.1", allowed_methods=["GET", "POST"])

            attempt, finding, bounty_result, package = _assemble(
                candidate, poc, _auth_invariant(), endpoint, _verifier(timeout_seconds=1), scope,
            )

            self.assertEqual(attempt.status.value, "inconclusive")
            self.assertIsNone(finding)
            self.assertIsNone(package)

    def test_missing_evidence_refs_produces_no_eligible_package(self) -> None:
        """【契约 4】缺失 evidence_refs / provenance → 无合格提交包（Fail-Closed）。"""
        with LocalFixtureServer() as server:
            candidate = _candidate(evidence_refs=[])  # 无证据支撑
            endpoint = _endpoint(method="GET", path="/ok", endpoint_id="GET:/ok")
            poc = PoCSpecification(
                poc_type=PoCType.CURL, method="GET", target_url=f"{server.base_url}/ok",
                payload_bytes=b"", expected_status_code=200, expected_markers=["fixture_ready"],
            )
            scope = ResearchScope(target_domain="127.0.0.1", allowed_methods=["GET", "POST"])

            attempt, finding, bounty_result, package = _assemble(
                candidate, poc, _auth_invariant(), endpoint, _verifier(), scope,
            )

            self.assertTrue(attempt.is_blocked)
            self.assertEqual(attempt.blocked_error.code, "MISSING_EVIDENCE")
            self.assertIsNone(finding)
            self.assertIsNone(package)

    def test_gate_rejection_preserves_block_reason(self) -> None:
        """【契约 5】门禁拒绝保留阻断原因：越界 Finding 经 BountyEligibilityGate 判定为
        REJECTED_OUT_OF_SCOPE，is_eligible=False 且 rationale 非空（不伪造合格）。"""
        with LocalFixtureServer() as server:
            candidate = _candidate(evidence_refs=["EV-ASSEMBLE-01"])
            endpoint = _endpoint(method="GET", path="/ok", endpoint_id="GET:/ok")
            poc = PoCSpecification(
                poc_type=PoCType.CURL, method="GET", target_url=f"{server.base_url}/ok",
                headers={"Accept": "application/json"}, payload_bytes=b"",
                expected_status_code=200, expected_markers=["fixture_ready"],
                reproducible_curl=f"curl -s -i -X GET '{server.base_url}/ok'",
            )
            # 交战规则排除该端点路径 → 门禁拒绝。
            scope = ResearchScope(
                target_domain="127.0.0.1", allowed_methods=["GET", "POST"],
                excluded_paths=["/ok"],
            )

            attempt, finding, bounty_result, package = _assemble(
                candidate, poc, _auth_invariant(), endpoint, _verifier(), scope,
            )

            # 晋级仍成功（因果事实成立），但赏金资格门禁拒绝并保留阻断原因。
            self.assertIsNotNone(finding)
            self.assertEqual(finding.verdict, Verdict.CONFIRMED)
            self.assertFalse(bounty_result.is_eligible)
            self.assertEqual(bounty_result.status.value, "REJECTED_OUT_OF_SCOPE")
            self.assertTrue(bounty_result.rationale)
            # 提交包已装配（人工可审），但未通过资格核验。
            self.assertIsInstance(package, BountySubmissionPackage)

    def test_correct_linkage_finding_poc_verification_evidence_id_sha256(self) -> None:
        """【契约 6】正确的 Finding / PoC / 验证↔evidence_id / SHA-256 关联。"""
        with LocalFixtureServer() as server:
            evidence_id = "EV-ASSEMBLE-01"
            candidate = _candidate(evidence_refs=[evidence_id])
            endpoint = _endpoint(method="GET", path="/ok", endpoint_id="GET:/ok")
            poc = PoCSpecification(
                poc_type=PoCType.CURL, method="GET", target_url=f"{server.base_url}/ok",
                headers={"Accept": "application/json"}, payload_bytes=b"",
                expected_status_code=200, expected_markers=["fixture_ready"],
                reproducible_curl="curl -s -i -X GET 'http://127.0.0.1/ok'",
            )
            scope = ResearchScope(target_domain="127.0.0.1", allowed_methods=["GET", "POST"])

            attempt, finding, bounty_result, package = _assemble(
                candidate, poc, _auth_invariant(), endpoint, _verifier(), scope,
            )

            # evidence_id 在 Candidate / attempt / finding / 提交包之间一致可追溯。
            self.assertEqual(attempt.evidence_refs, [evidence_id])
            self.assertEqual(finding.evidence_refs, [evidence_id])
            self.assertIn(evidence_id, package.evidence_summary)
            # PoC 代码在 finding 与提交包之间一致。
            self.assertEqual(finding.poc_code, poc.reproducible_curl)
            self.assertEqual(package.poc_code, poc.reproducible_curl)
            # 验证来源 artifact SHA-256（content_hash）完整保留且为合法 64 位 hex。
            self.assertTrue(attempt.verification.content_hash)
            self.assertEqual(len(attempt.verification.content_hash), 64)

    def test_no_external_submission_and_candidate_status_unchanged(self) -> None:
        """【契约 7】不触发外部 bounty 提交，不修改 Candidate 状态以伪造晋级。

        compose_from_finding 仅装配人工可审的提交包产物；验证入口不改写 Candidate.status，
        晋级由 PromotionGate 在 FindingRecord 上完成（非伪造晋级）。
        """
        with LocalFixtureServer() as server:
            candidate = _candidate(evidence_refs=["EV-ASSEMBLE-01"])
            endpoint = _endpoint(method="GET", path="/ok", endpoint_id="GET:/ok")
            poc = PoCSpecification(
                poc_type=PoCType.CURL, method="GET", target_url=f"{server.base_url}/ok",
                headers={"Accept": "application/json"}, payload_bytes=b"",
                expected_status_code=200, expected_markers=["fixture_ready"],
                reproducible_curl=f"curl -s -i -X GET '{server.base_url}/ok'",
            )
            scope = ResearchScope(target_domain="127.0.0.1", allowed_methods=["GET", "POST"])

            attempt, finding, bounty_result, package = _assemble(
                candidate, poc, _auth_invariant(), endpoint, _verifier(), scope,
            )

            # Candidate 状态未被改写（验证入口契约 5：不修改候选状态）。
            self.assertEqual(candidate.status, CandidateStatus.VALIDATING)
            # 晋级发生在 FindingRecord 上（非伪造晋级）。
            self.assertEqual(finding.verdict, Verdict.CONFIRMED)
            # 提交包为人工可审的装配产物，无 submitted 标记 / 未触发外部提交引擎。
            self.assertIsInstance(package, BountySubmissionPackage)
            self.assertIsNone(getattr(package, "submitted", None))


if __name__ == "__main__":
    unittest.main()
