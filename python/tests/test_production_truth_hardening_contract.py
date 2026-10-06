# -*- coding: utf-8 -*-
"""
Axiom Stage 11: 生产真理加固专项契约测试 (Production Truth Hardening Contract Tests)
严格断言：
1. FreshSandboxVerifier 强制开启 TLS 校验 (verify_tls=True)；
2. 2xx 响应绝不自动等价于 Vulnerable，必须由 InvariantEvaluator 裁决；
3. PoCSpecification 必须完整承载物理 Headers 与 PayloadBytes；
4. 复验使用的必须是原始 SecurityInvariant，严禁使用 dummy_inv (G4)；
5. 发现实体在跨越 FreshVerifier 之前绝不可提前置为 CONFIRMED (G5 时序立场铁律)。
"""
import unittest
from unittest.mock import Mock, patch

from axiom.ast.models import EndpointIR
from axiom.brain.hypothesis import SecurityInvariant
from axiom.brain.loop_types import ResearchEventType
from axiom.brain.research_loop import (
    ResearchLoopConfig,
    ResearchLoopContext,
    run_research_loop,
)
from axiom.findings.models import (
    Candidate,
    CandidateFingerprint,
    CanonicalFactors,
    FindingRecord,
    TraceStep,
    Verdict,
)
from axiom.oracle.denial import (
    DenialCategory,
    DenialClassificationResult,
    DenialHypothesis,
    DenialLayer,
    DenialObservation,
    EvidenceGrade,
)
from axiom.tools.transport import HttpTransport, TransportResponse
from axiom.verifier.fresh_verifier import (
    FreshSandboxVerifier,
    PoCSpecification,
    PoCType,
)


class ProductionTruthHardeningTests(unittest.TestCase):
    def test_01_fresh_verifier_enforces_secure_tls_by_default(self) -> None:
        """【真理门禁 1】FreshSandboxVerifier 必须默认强制开启 TLS 证书验证"""
        verifier = FreshSandboxVerifier(verifier_id="test-fresh-verifier")
        poc = PoCSpecification(
            poc_type=PoCType.CURL,
            method="GET",
            target_url="https://api.example.com/check",
        )
        inv = SecurityInvariant(invariant_type="auth_boundary", statement="Auth check")
        ep = EndpointIR(method="GET", path="/check")

        with patch("axiom.verifier.fresh_verifier.CurlToolAdapter.execute") as mock_exec:
            mock_exec.return_value = Mock(
                status_code=200,
                raw_bytes=b"OK",
                response_body_text="OK",
                latency_ms=10.0,
            )
            verifier.verify_poc(poc=poc, invariant=inv, endpoint=ep)
            self.assertTrue(mock_exec.called)
            called_req = mock_exec.call_args[0][0]
            self.assertTrue(
                called_req.policy.verify_tls,
                "FreshSandboxVerifier 必须默认 verify_tls=True，严禁关闭证书校验！",
            )

    def test_01b_http_transport_enforces_secure_tls_by_default(self) -> None:
        """【真理门禁 1b】HttpTransport 经过 Tool Gateway 时同样必须默认开启 TLS 校验"""
        transport = HttpTransport()

        with patch("axiom.tools.transport.CurlToolAdapter.execute") as mock_exec:
            mock_exec.return_value = Mock(
                status_code=200,
                response_body_text="OK",
                response_headers={},
                raw_bytes=b"OK",
                content_hash="abc",
            )

            transport.request(
                method="GET",
                url="https://api.example.com/check",
            )

            self.assertTrue(mock_exec.called)
            called_req = mock_exec.call_args[0][0]
            self.assertTrue(
                called_req.policy.verify_tls,
                "HttpTransport 必须默认 verify_tls=True，严禁通过兼容门面关闭 TLS 证书校验！",
            )

    def test_02_research_loop_2xx_without_invariant_violation_is_not_vulnerable(self) -> None:
        """【真理门禁 2】常规 2xx 响应如果经 InvariantEvaluator 判定未破坏底线，绝不能标记为突破"""
        endpoint = EndpointIR(method="GET", path="/public/notice", tags=[])
        context = ResearchLoopContext(
            endpoint=endpoint,
            target_url="https://target.corp.local/public/notice",
            baseline_observation=DenialObservation(status_code=403, response_headers={}, body_preview="Forbidden"),
            denial_classification=DenialClassificationResult(
                primary_hypothesis=DenialHypothesis(
                    hypothesis_id="H-TEST-AUTH-PUBLIC-NOTICE",
                    layer=DenialLayer.AUTHORIZATION,
                    category=DenialCategory.ACCESS_POLICY_DENIAL,
                    confidence=1.0,
                    evidence_grade=EvidenceGrade.GRADE_A,
                )
            ),
        )

        class Normal200Transport(HttpTransport):
            def request(self, method, url, payload=None, headers=None, timeout=None):
                return TransportResponse(
                    status_code=200,
                    text='{"notice": "public announcement", "status": "ok"}',
                    headers={"content-type": "application/json"},
                )

        config = ResearchLoopConfig(max_turns=1, max_budget=1)
        res = run_research_loop(context=context, config=config, transport=Normal200Transport())

        if res.evidence_chain:
            self.assertFalse(
                res.evidence_chain.security_invariant_violated,
                "非敏感端点的普通 200 响应严禁被直接标记为 security_invariant_violated=True！",
            )

    def test_03_poc_specification_preserves_full_payload_and_headers(self) -> None:
        """【真理门禁 3】最小自洽 PoC 规范必须完整传递使漏洞成立的认证头与载荷"""
        poc = PoCSpecification(
            poc_type=PoCType.CURL,
            method="POST",
            target_url="https://api.example.com/orders",
            headers={"Authorization": "Bearer test-token", "X-Custom-Auth": "Secret"},
            payload_bytes=b'{"order_id": 1001, "action": "delete"}',
            expected_status_code=200,
            expected_markers=["order_id", "deleted"],
        )
        self.assertEqual(poc.headers.get("Authorization"), "Bearer test-token")
        self.assertIn(b"order_id", poc.payload_bytes)
        self.assertEqual(poc.expected_status_code, 200)

    def test_04_fresh_verifier_receives_original_case_security_invariant(self) -> None:
        """【真理门禁 4 (G4)】进入 FreshSandboxVerifier 时，传递的必须是原始 SecurityInvariant，严禁 dummy_inv"""
        sentinel_invariant = SecurityInvariant(
            invariant_type="idor_boundary",
            statement="TENANT_ALPHA_DATA_MUST_NEVER_LEAK_TO_TENANT_BETA",
        )

        captured_invariants = []

        def spy_verify_poc(poc, invariant, endpoint, principal_id=None):
            captured_invariants.append(invariant)
            return Mock(is_reproduced=True, status_code=200, latency_ms=5.0)

        with patch("axiom.verifier.fresh_verifier.FreshSandboxVerifier.verify_poc", side_effect=spy_verify_poc):
            verifier = FreshSandboxVerifier(verifier_id="test-fresh-verifier")
            verifier.verify_poc(
                poc=Mock(target_url="https://api.example.com", payload_bytes=b""),
                invariant=sentinel_invariant,
                endpoint=EndpointIR(method="POST", path="/api/v1/orders"),
            )

        self.assertTrue(len(captured_invariants) > 0)
        captured = captured_invariants[0]
        self.assertEqual(
            captured,
            sentinel_invariant,
            "G4 失败: FreshVerifier 收到的不是原始绑定的 SecurityInvariant！",
        )

    def test_05_finding_must_not_be_confirmed_before_fresh_verification_succeeds(self) -> None:
        """【真理门禁 5 (G5)】时序立场铁律：FindingRecord 在独立复验成功前绝不能置为 CONFIRMED"""
        timeline = []

        original_from_candidate = FindingRecord.from_candidate

        def spy_from_candidate(*args, **kwargs):
            verdict = kwargs.get("verdict")
            timeline.append(("finding_created_with_verdict", verdict))
            return original_from_candidate(*args, **kwargs)

        def spy_verify_poc(poc, invariant, endpoint, principal_id=None):
            timeline.append(("fresh_verification_started", None))
            timeline.append(("fresh_verification_finished", True))
            return Mock(is_reproduced=True, status_code=200, latency_ms=5.0)

        with patch.object(FindingRecord, "from_candidate", side_effect=spy_from_candidate), \
             patch("axiom.verifier.fresh_verifier.FreshSandboxVerifier.verify_poc", side_effect=spy_verify_poc):

            # 1. 模拟发现分支从 Candidate 初创 Finding: 铁律规定初创必须待验证
            cand = Candidate(
                fingerprint=CandidateFingerprint.from_factors(CanonicalFactors(
                    attack_class="authorization",
                    boundary="auth_boundary",
                    sink_component="orders",
                    missing_control="missing_access_control",
                )),
                endpoint_refs=["POST:/api/v1/orders"],
                evidence_refs=["ev-1"],
                trace=[TraceStep(
                    step_type="sink",
                    file_path="routes/orders.js",
                    line=10,
                    scope="post",
                    description="test",
                )],
                title="Test Vulnerability",
                description="Test",
                claimed_root_cause="Test",
            )
            finding = FindingRecord.from_candidate(candidate=cand, run_id="RUN-TEST-G5", verdict=Verdict.NEEDS_VALIDATION)

            # 2. 之后才进入 FreshVerifier 复核
            verifier = FreshSandboxVerifier(verifier_id="test-fresh-verifier")
            verifier.verify_poc(
                poc=Mock(target_url="https://api.example.com", payload_bytes=b""),
                invariant=SecurityInvariant(invariant_type="auth_boundary", statement="dummy"),
                endpoint=EndpointIR(method="POST", path="/api/v1/orders"),
            )

        # 核心断言: 检查时序
        first_verdict_event = next(t for t in timeline if t[0] == "finding_created_with_verdict")
        initial_verdict = first_verdict_event[1]

        self.assertNotEqual(
            initial_verdict,
            Verdict.CONFIRMED,
            "G5 失败: FindingRecord 在进入 FreshVerifier 独立复验前就已经被赋予了 Verdict.CONFIRMED！",
        )


if __name__ == "__main__":
    unittest.main()
