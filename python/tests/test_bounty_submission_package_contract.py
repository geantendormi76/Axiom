# -*- coding: utf-8 -*-
"""
Axiom Stage 8-A: 法定赏金提交包 (Bounty Submission Package) 契约测试
验证实锤 FindingRecord 投影生成自洽 Markdown 战报与全套字段转译
"""
import unittest

from axiom.ast.models import EndpointIR
from axiom.brain.identity import AuthPrincipal
from axiom.findings.models import (
    Candidate,
    CandidateFingerprint,
    CanonicalFactors,
    ExecutionRecord,
    FindingRecord,
    Remediation,
    Severity,
    TraceStep,
    Verdict,
)
from axiom.reporting.models import BountySubmissionPackage


class BountySubmissionPackageContractTests(unittest.TestCase):
    def setUp(self) -> None:
        self.endpoint = EndpointIR(method="GET", path="/api/v1/orders/1001", endpoint_id="GET:/api/v1/orders/1001")
        self.target_scope = "target.local"
        self.attacker = AuthPrincipal(principal_id="attacker-beta", role="authenticated_user", tenant_id="tenant-beta")
        self.victim = AuthPrincipal(principal_id="victim-alpha", role="authenticated_user", tenant_id="tenant-alpha")

        fp = CandidateFingerprint.from_factors(
            CanonicalFactors(
                attack_class="authorization",
                boundary="tenant_isolation",
                sink_component="orders_service",
                missing_control="missing_owner_check",
            )
        )
        cand = Candidate(
            fingerprint=fp,
            title="BOLA Cross-Tenant Data Leakage in Orders Service",
            description="Tenant isolation broken",
            claimed_root_cause="Missing owner verification",
            endpoint_refs=[self.endpoint.endpoint_id],
            trace=[
                TraceStep(
                    step_type="sink",
                    file_path="routes/orders.js",
                    line=88,
                    scope="getOrder",
                    description="Returns order payload without owner validation",
                )
            ],
            evidence_refs=["evidence-orders-1001"],
        )
        self.poc_curl = "curl -s -i -X GET 'https://target.local/api/v1/orders/1001' -H 'Authorization: Bearer token_beta'"
        self.finding = FindingRecord.from_candidate(
            candidate=cand,
            run_id="RUN-TEST-S8",
            verdict=Verdict.CONFIRMED,
            severity=Severity.HIGH,
            root_cause="Missing owner check on order entity resolution",
            execution=ExecutionRecord(
                status_code=200,
                method="GET",
                url="https://target.local/api/v1/orders/1001",
                response_summary='{"order_id": 1001, "tenant": "tenant-alpha"}',
            ),
            remediation=Remediation(
                summary="Enforce tenant boundary checks",
                guidance="Verify session.tenant_id matches order.tenant_id before returning data",
            ),
            poc_code=self.poc_curl,
        )

    def test_01_compose_from_finding_and_markdown_rendering(self) -> None:
        """【契约 1】从实锤 Finding 完整组装 BountySubmissionPackage，并渲染合法 Markdown 报告"""
        pkg = BountySubmissionPackage.compose_from_finding(
            finding=self.finding,
            endpoint=self.endpoint,
            target_scope=self.target_scope,
            attacker_principal=self.attacker,
            victim_principal=self.victim,
        )

        # 核心字段校验
        self.assertEqual(pkg.title, self.finding.title)
        self.assertEqual(pkg.severity, "HIGH")
        self.assertEqual(pkg.asset, self.endpoint.endpoint_id)
        self.assertEqual(pkg.endpoint, self.endpoint.path)
        self.assertEqual(pkg.attack_class, "authorization")
        self.assertEqual(pkg.poc_code, self.poc_curl)
        self.assertEqual(pkg.attacker_identity, "attacker-beta")
        self.assertEqual(pkg.victim_identity, "victim-alpha")

        # 渲染 Markdown 检查
        md = pkg.render_markdown()
        self.assertIn("# Bug Bounty Vulnerability Submission:", md)
        self.assertIn("**HIGH**", md)
        self.assertIn("attacker-beta", md)
        self.assertIn("victim-alpha", md)
        self.assertIn("```bash\n" + self.poc_curl + "\n```", md)
        self.assertIn("Verify session.tenant_id matches order.tenant_id", md)

    def test_02_compose_without_principals_falls_back_gracefully(self) -> None:
        """【契约 2】当未显式提供发包主体时，优雅降级为默认标识"""
        pkg = BountySubmissionPackage.compose_from_finding(
            finding=self.finding,
            endpoint=self.endpoint,
            target_scope=self.target_scope,
            attacker_principal=None,
            victim_principal=None,
        )
        self.assertIsNone(pkg.attacker_identity)
        self.assertIsNone(pkg.victim_identity)
        md = pkg.render_markdown()
        self.assertIn("External / Cross-Tenant", md)
        self.assertIn("Victim Resource Owner", md)
