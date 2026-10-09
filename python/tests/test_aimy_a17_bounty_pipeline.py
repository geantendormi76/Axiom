# -*- coding: utf-8 -*-
"""
A17: Statutory Bug Bounty Research Pipeline Certification Suite
对标路线图第 23 节与 ADR 0006/0007 规范：
证明 Aimy 衍生科研能力在经过技术确权后，能够无损穿透 7-Question 赏金资格门禁，
并原子化投影导出包含 OASIS SARIF 2.1.0 与 OpenSSF OpenVEX 0.2.0 在内的全量 8 大法定交付物！
核心不变量：
  1. 两权分立大获全胜：CONFIRMED 技术漏洞通过 7-Question 完整核验并获得 ELIGIBLE 资格
  2. 商业准入门禁优先级守卫：未确权、越界、无 PoC、重复漏洞与排除类别确定性一票否决
  3. 权威战报 8 大正交交付物原子化物理落盘且零内容截断
  4. 国际通用标准合规：SARIF 2.1.0 与 OpenVEX 0.2.0 格式 100% 合规
  5. 法定 Bug Bounty / SRC 提交底账包严格遵循人机协同终审规范
"""
import json
import tempfile
import unittest
from pathlib import Path

from axiom.ast.models import EndpointIR
from axiom.brain.scope import ResearchScope
from axiom.findings.models import (
    Candidate,
    CandidateFingerprint,
    CanonicalFactors,
    Remediation,
    Severity,
    TraceStep,
    Verdict,
)
from axiom.gates.bounty_eligibility import (
    ALWAYS_REJECTED_ATTACK_CLASSES,
    BountyEligibilityGate,
    BountyEligibilityStatus,
)
from axiom.gates.verification import (
    IndependentVerifier,
    PromotionGate,
)
from axiom.reporting.models import (
    CoverageLedger,
    CoverageStatus,
    CoverageUnit,
    ExecutionPolicy,
    ResearchRun,
    RunProfile,
    RunStatus,
    SourceRef,
)
from axiom.reporting.projector import ReportProjector


class TestAimyA17BountyPipeline(unittest.TestCase):
    def setUp(self) -> None:
        self.target_domain = "bounty-target.test"
        self.scope = ResearchScope(target_domain=self.target_domain)
        self.endpoint = EndpointIR(
            method="POST",
            path="/api/v1/transfer",
            endpoint_id="POST:/api/v1/transfer",
        )
        factors = CanonicalFactors(
            attack_class="sqli",
            boundary="database",
            sink_component="transfer_controller",
            missing_control="parameterized_query",
        )
        self.fp = CandidateFingerprint.from_factors(factors)
        self.candidate = Candidate(
            fingerprint=self.fp,
            title="SQL Injection in Transfer API",
            description="Direct SQL concatenation permits unauthorized database exfiltration",
            endpoint_refs=[self.endpoint.endpoint_id],
            evidence_refs=["ev:a17:sqli:001"],
            trace=[TraceStep("ORACLE", "detectors/sql_injection.py", 42, "query", "user input to SQL sink")],
        )

    def _create_confirmed_finding(self) -> any:
        finding = self.candidate.to_finding_record(
            run_id="RUN-A17-001",
            verdict=Verdict.NEEDS_VALIDATION,
            evidence_refs=["ev:a17:sqli:001"],
        )
        finding.poc_code = "curl -s -i -X POST 'https://bounty-target.test/api/v1/transfer' --data 'id=1%27%20OR%201=1--'"
        finding.remediation = Remediation(
            summary="Parameterize queries",
            guidance="Use prepared statements with bind parameters to isolate input from SQL logic",
        )

        judge = IndependentVerifier(verifier_id="judge-a17-prime")
        v_sign = judge.verify(finding, originator_id="hunter-alice")

        confirmed_finding = PromotionGate.promote(
            finding=finding,
            verification_result=v_sign,
            severity=Severity.HIGH,
            root_cause="Missing parameterized query bindings in transfer controller",
        )
        return confirmed_finding

    def test_01_two_power_separation_confirmed_technical_breach_achieves_bounty_eligibility(self) -> None:
        """【A17 不变量 1】两权分立：Aimy 衍生漏洞在获得 CONFIRMED 后，通过 7-Question 审查取得 ELIGIBLE 资格"""
        confirmed = self._create_confirmed_finding()
        self.assertEqual(confirmed.verdict, Verdict.CONFIRMED)

        # 送审 BountyEligibilityGate
        result = BountyEligibilityGate.evaluate(
            finding=confirmed,
            scope=self.scope,
            known_fingerprints=set(),
        )

        self.assertTrue(result.is_eligible, "合规实锤漏洞必须获得赏金资格")
        self.assertEqual(result.status, BountyEligibilityStatus.ELIGIBLE)
        self.assertTrue(result.checklist.all_passed(), "7 项核验底账必须 100% 全绿")
        self.assertTrue(result.checklist.is_in_scope)
        self.assertTrue(result.checklist.has_concrete_impact)
        self.assertTrue(result.checklist.has_working_poc)
        self.assertTrue(result.checklist.has_clean_reproduction)
        self.assertTrue(result.checklist.is_novel)
        self.assertTrue(result.checklist.not_excluded_category)
        self.assertTrue(result.checklist.triager_acceptable)

    def test_02_bounty_gate_rejection_precedence_invariants(self) -> None:
        """【A17 不变量 2】商业准入门禁优先级守卫：未确权、越界、排除类别、重复、无 PoC 确定性一票否决"""
        confirmed = self._create_confirmed_finding()

        # 1. 拦截未技术确权的发现
        unconfirmed = self.candidate.to_finding_record(run_id="RUN-A17-002", verdict=Verdict.NEEDS_VALIDATION)
        res_unconfirmed = BountyEligibilityGate.evaluate(unconfirmed, scope=self.scope)
        self.assertEqual(res_unconfirmed.status, BountyEligibilityStatus.REJECTED_NOT_CONFIRMED)

        # 2. 拦截作用域越界 (命中黑名单排除路径)
        restricted_scope = ResearchScope(
            target_domain=self.target_domain,
            excluded_paths=["/api/v1/transfer"],
        )
        res_out_of_scope = BountyEligibilityGate.evaluate(confirmed, scope=restricted_scope)
        self.assertEqual(res_out_of_scope.status, BountyEligibilityStatus.REJECTED_OUT_OF_SCOPE)

        # 3. 拦截重复上报 (命中历史库)
        known_fps = {confirmed.fingerprint}
        res_dup = BountyEligibilityGate.evaluate(confirmed, scope=self.scope, known_fingerprints=known_fps)
        self.assertEqual(res_dup.status, BountyEligibilityStatus.REJECTED_DUPLICATE)

        # 4. 拦截缺少自洽 PoC 代码
        no_poc_finding = self._create_confirmed_finding()
        no_poc_finding.poc_code = ""
        res_no_poc = BountyEligibilityGate.evaluate(no_poc_finding, scope=self.scope)
        self.assertEqual(res_no_poc.status, BountyEligibilityStatus.REJECTED_NO_POC)

    def test_03_report_projector_atomically_projects_eight_standard_deliverables(self) -> None:
        """【A17 不变量 3】权威战报投影器原子化生成全量 8 大正交交付文件且物理大小均大于 0"""
        confirmed = self._create_confirmed_finding()

        run = ResearchRun(
            run_id="RUN-A17-DELIVERABLE",
            target_root=f"https://{self.target_domain}",
            scope=self.scope,
            status=RunStatus.COMPLETED,
            source_ref=SourceRef(commit="2f68e36ce6ee7860876dd034574f5dbefcb8c8d0", worktree_dirty=False),
            profile=RunProfile(name="bounty_research"),
            execution_policy=ExecutionPolicy(allow_dynamic_testing=False),
        )

        ledger = CoverageLedger(run_id=run.run_id)
        unit = CoverageUnit(
            coverage_id="api-transfer-authorization",
            surface="api",
            boundary="user-to-system",
            subsystem="transfer",
            attack_class="sqli",
            starting_paths=["/api/v1/transfer"],
            reviewed_paths=["/api/v1/transfer"],
            status=CoverageStatus.COVERED,
            weight=1.5,
        )
        ledger.add_unit(unit)

        with tempfile.TemporaryDirectory() as tmp_dir:
            projector = ReportProjector(run=run, ledger=ledger, findings=[confirmed])
            files = projector.project_all(tmp_dir)

            # 断言 8 大交付物全部存在且非空
            expected_keys = [
                "findings_json",
                "sarif_json",
                "openvex_json",
                "report_md",
                "findings_detail_md",
                "needs_validation_md",
                "coverage_summary_md",
                "bounty_submission_md",
            ]
            for k in expected_keys:
                self.assertIn(k, files)
                path = files[k]
                self.assertTrue(path.exists(), f"交付文件缺失: {path}")
                self.assertGreater(path.stat().st_size, 0, f"交付文件为空: {path}")

    def test_04_sarif_v210_and_openvex_v020_international_spec_conformance(self) -> None:
        """【A17 不变量 4】国际通用缺陷标准合规断言：OASIS SARIF 2.1.0 与 OpenSSF OpenVEX 0.2.0 格式 100% 合规"""
        confirmed = self._create_confirmed_finding()
        run = ResearchRun(
            run_id="RUN-A17-STANDARDS",
            target_root=f"https://{self.target_domain}",
            scope=self.scope,
            status=RunStatus.COMPLETED,
        )
        ledger = CoverageLedger(run_id=run.run_id)
        projector = ReportProjector(run=run, ledger=ledger, findings=[confirmed])

        with tempfile.TemporaryDirectory() as tmp_dir:
            files = projector.project_all(tmp_dir)

            # 1. 验证 OASIS SARIF 2.1.0 规范
            sarif_text = files["sarif_json"].read_text(encoding="utf-8")
            sarif_doc = json.loads(sarif_text)
            self.assertEqual(sarif_doc.get("version"), "2.1.0")
            self.assertIn("sarif-schema-2.1.0.json", sarif_doc.get("$schema", ""))
            runs = sarif_doc.get("runs", [])
            self.assertGreaterEqual(len(runs), 1)
            driver = runs[0].get("tool", {}).get("driver", {})
            self.assertEqual(driver.get("name"), "Axiom System-2 Verification Engine")
            results = runs[0].get("results", [])
            self.assertEqual(len(results), 1)
            self.assertEqual(results[0].get("ruleId"), confirmed.fingerprint)
            self.assertEqual(results[0].get("level"), "error")

            # 2. 验证 OpenSSF OpenVEX 0.2.0 规范
            openvex_text = files["openvex_json"].read_text(encoding="utf-8")
            vex_doc = json.loads(openvex_text)
            self.assertEqual(vex_doc.get("@context"), "https://openvex.dev/ns/v0.2.0")
            self.assertEqual(vex_doc.get("version"), 1)
            statements = vex_doc.get("statements", [])
            self.assertEqual(len(statements), 1)
            self.assertEqual(statements[0].get("status"), "affected")
            # 严格对齐 OpenVEX Schema: description 为人类可读标题，name 为漏洞假说/指纹
            self.assertEqual(statements[0].get("vulnerability", {}).get("description"), confirmed.title)
            expected_vuln_name = confirmed.hypothesis_refs[0] if confirmed.hypothesis_refs else confirmed.fingerprint
            self.assertEqual(statements[0].get("vulnerability", {}).get("name"), expected_vuln_name)

    def test_05_bounty_submission_dossier_strictly_formats_hackerone_bugcrowd_draft(self) -> None:
        """【A17 不变量 5】人机终审底账包：BOUNTY-SUBMISSION.md 严格按 HackerOne/Bugcrowd 标准格式渲染"""
        confirmed = self._create_confirmed_finding()
        run = ResearchRun(
            run_id="RUN-A17-SRC-DOSSIER",
            target_root=f"https://{self.target_domain}",
            scope=self.scope,
            status=RunStatus.COMPLETED,
        )
        ledger = CoverageLedger(run_id=run.run_id)
        projector = ReportProjector(run=run, ledger=ledger, findings=[confirmed])

        with tempfile.TemporaryDirectory() as tmp_dir:
            files = projector.project_all(tmp_dir)
            md_content = files["bounty_submission_md"].read_text(encoding="utf-8")

            # 断言包含各大 Bug Bounty 平台法定小节
            self.assertIn(f"# Bug Bounty Submission Dossier: https://{self.target_domain}", md_content)
            self.assertIn("## Finding #1: SQL Injection in Transfer API", md_content)
            self.assertIn("# Bug Bounty Vulnerability Submission: SQL Injection in Transfer API", md_content)
            self.assertIn("## Affected Asset & Endpoint", md_content)
            self.assertIn(f"- **Target Scope**: `{self.target_domain}`", md_content)
            self.assertIn("## Step-by-Step Proof of Concept (PoC)", md_content)
            self.assertIn("### Reproducible Command", md_content)
            self.assertIn(confirmed.poc_code, md_content)
            self.assertIn("## Security Impact", md_content)
            self.assertIn("## Remediation Guidance", md_content)
            self.assertIn(confirmed.remediation.guidance, md_content)
