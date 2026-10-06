# -*- coding: utf-8 -*-
"""
Axiom Stage 8-B: 权威战报投影器 (Report Projector) 契约测试
验证全量 7 大正交交付物生成、OASIS SARIF 2.1.0 标准遵循与可复现 PoC 渲染
"""
import json
from pathlib import Path
import tempfile
import unittest

from axiom.brain.scope import ResearchScope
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
from axiom.gates.verification import IndependentVerifier
from axiom.reporting.models import (
    CoverageLedger,
    CoverageStatus,
    CoverageUnit,
    ResearchRun,
    RunStatus,
)
from axiom.reporting.projector import ReportProjector


class ReportingProjectionsContractTests(unittest.TestCase):
    def setUp(self) -> None:
        self.run = ResearchRun(
            run_id="RUN-TEST-S8B",
            target_root="target.local",
            scope=ResearchScope(target_domain="target.local"),
            status=RunStatus.COMPLETED,
        )

        self.ledger = CoverageLedger(run_id="RUN-TEST-S8B")
        self.unit = CoverageUnit(
            coverage_id="api-orders-authorization",
            surface="api",
            boundary="tenant_isolation",
            subsystem="orders",
            attack_class="authorization",
            starting_paths=["/api/v1/orders"],
            status=CoverageStatus.COVERED,
            reviewed_paths=["/api/v1/orders"],
            check_refs=["CHK-AUTH-GET"],
        )
        self.ledger.add_unit(self.unit)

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
            title="BOLA in Orders Service",
            description="Tenant isolation broken",
            claimed_root_cause="Missing owner verification",
            endpoint_refs=["GET:/api/v1/orders/1001"],
            coverage_refs=["api-orders-authorization"],
            trace=[
                TraceStep(
                    step_type="sink",
                    file_path="routes/orders.js",
                    line=42,
                    scope="getOrder",
                    description="Returns order object without owner check",
                )
            ],
            evidence_refs=["evidence-uuid-01"],
        )
        self.sample_poc = "curl -s -i -X GET 'https://target.local/api/v1/orders/1001' \\\n  -H 'Authorization: Bearer test_token'"
        self.finding_confirmed = FindingRecord.from_candidate(
            candidate=cand,
            run_id="RUN-TEST-S8B",
            verdict=Verdict.CONFIRMED,
            severity=Severity.HIGH,
            root_cause="Missing owner check on order entity",
            execution=ExecutionRecord(
                status_code=200,
                method="GET",
                url="https://target.local/api/v1/orders/1001",
                response_summary='{"order_id": 1001}',
            ),
            remediation=Remediation(
                summary="Add ownership check",
                guidance="Verify session.tenant_id == order.tenant_id",
            ),
            poc_code=self.sample_poc,
        )
        verifier = IndependentVerifier(verifier_id="verifier-audit-team")
        verifier.verify(self.finding_confirmed, originator_id="hunter-01")

        self.projector = ReportProjector(
            run=self.run,
            ledger=self.ledger,
            findings=[self.finding_confirmed],
        )

    def test_01_project_all_generates_all_seven_deliverables(self) -> None:
        """【契约 1】一键原子化输出全量 7 大正交交付产物 (包含 sarif_json 与 BOUNTY-SUBMISSION.md)"""
        with tempfile.TemporaryDirectory() as tmpdir:
            out_files = self.projector.project_all(tmpdir)
            self.assertEqual(len(out_files), 7)
            self.assertTrue(out_files["sarif_json"].exists())
            self.assertTrue(out_files["findings_json"].exists())
            self.assertTrue(out_files["report_md"].exists())
            self.assertTrue(out_files["findings_detail_md"].exists())
            self.assertTrue(out_files["needs_validation_md"].exists())
            self.assertTrue(out_files["coverage_summary_md"].exists())
            self.assertTrue(out_files["bounty_submission_md"].exists())

            bounty_content = out_files["bounty_submission_md"].read_text(encoding="utf-8")
            self.assertIn("Bug Bounty", bounty_content)
            self.assertIn("## Step-by-Step Proof of Concept (PoC)", bounty_content)
            self.assertIn(self.sample_poc, bounty_content)

    def test_02_projected_sarif_json_satisfies_oasis_standard(self) -> None:
        """【契约 2】导出的 sarif.json 100% 符合 OASIS SARIF 2.1.0 国际核心 Schema"""
        sarif_str = self.projector.render_sarif_json()
        doc = json.loads(sarif_str)
        self.assertEqual(doc["version"], "2.1.0")
        self.assertIn("sarif-schema-2.1.0.json", doc["$schema"])
        runs = doc.get("runs", [])
        self.assertEqual(len(runs), 1)
        results = runs[0].get("results", [])
        self.assertEqual(len(results), 1)
        res = results[0]
        self.assertEqual(res["level"], "error")
        self.assertEqual(res["ruleId"], self.finding_confirmed.fingerprint)
        self.assertEqual(res["locations"][0]["physicalLocation"]["artifactLocation"]["uri"], "routes/orders.js")
        self.assertEqual(res["locations"][0]["physicalLocation"]["region"]["startLine"], 42)

    def test_03_projected_findings_detail_and_json_renders_reproducible_poc(self) -> None:
        """【契约 3】深度战报 FINDINGS-DETAIL.md 必须渲染独立 PoC 代码块，且 findings.json 完整沉淀 poc_code 契约"""
        # 1. 验证 findings.json
        findings_json_str = self.projector.render_findings_json()
        doc = json.loads(findings_json_str)
        f_entry = doc["findings"][0]
        self.assertIn("poc_code", f_entry)
        self.assertEqual(f_entry["poc_code"], self.sample_poc)

        # 2. 验证 FINDINGS-DETAIL.md
        detail_md = self.projector.render_findings_detail_md()
        self.assertIn("### 4. 独立漏洞复现 PoC (Reproducible PoC)", detail_md)
        self.assertIn("```bash\n" + self.sample_poc + "\n```", detail_md)
        self.assertIn("### 5. 架构修复与治理建议", detail_md)


if __name__ == "__main__":
    unittest.main()
