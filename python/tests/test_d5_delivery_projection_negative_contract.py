# -*- coding: utf-8 -*-
"""
Phase 5: 权威交付投影与国际法定格式合规 (Authoritative Delivery Projection) 负向架构测试
严格遵循 RED Phase 规范：证明当前 ReportProjector 缺失 OpenVEX 国际标准交付物与 render_openvex_json 方法。
"""

import copy
import json
import tempfile
import unittest

from axiom.brain.scope import ResearchScope, RoEEnforcementGate  # noqa: F401
from axiom.findings.models import (
    FindingRecord,
    FindingSchemaError,
    Remediation,
    Severity,
    TraceStep,
    Verdict,
    VerificationSummary,
)
from axiom.reporting.models import (
    CoverageLedger,
    CoverageStatus,
    CoverageUnit,
    ResearchRun,
    RunStatus,
)
from axiom.reporting.projector import ReportProjector


class DeliveryProjectionNegativeContractTests(unittest.TestCase):
    """交付投影绝对只读纯度与国际法定格式负向防线测试"""

    def setUp(self) -> None:
        self.scope = ResearchScope(target_domain="127.0.0.1")
        self.run = ResearchRun(
            run_id="RUN-PHASE5-TEST",
            target_root="127.0.0.1",
            scope=self.scope,
            status=RunStatus.COMPLETED,
        )
        self.ledger = CoverageLedger(run_id="RUN-PHASE5-TEST")
        self.ledger.add_unit(CoverageUnit(
            coverage_id="api-auth-unit",
            surface="api",
            boundary="tenant",
            subsystem="users",
            attack_class="authorization",
            starting_paths=["/api/users"],
            status=CoverageStatus.COVERED,
        ))

        self.confirmed_finding = FindingRecord(
            finding_id="FINDING-CONFIRMED-01",
            verdict=Verdict.CONFIRMED,
            fingerprint="fp:auth:users_api:001",
            title="Broken Object Level Authorization",
            description="Unauthorized cross-tenant access verified",
            root_cause="Missing object ownership verification",
            severity=Severity.HIGH,
            poc_code="curl -s 'http://127.0.0.1/api/users/99'",
            endpoint_refs=["GET:/api/users/99"],
            evidence_refs=["ev:wire:001"],
            remediation=Remediation(summary="Fix auth", guidance="Verify tenant token"),
            verification=VerificationSummary(
                independent_verified=True,
                verifier_id="auditor-prime",
                verdict="VERIFIED",
            ),
            trace=[TraceStep(step_type="sink", file_path="api.py", line=42, scope="view", description="leaked data")],
        )

        self.candidate_finding = FindingRecord(
            finding_id="FINDING-CANDIDATE-02",
            verdict=Verdict.NEEDS_VALIDATION,
            fingerprint="fp:auth:orders_api:002",
            title="Suspicious 200 on orders endpoint",
            description="Variant bypassed initial barrier but pending fresh replay",
            endpoint_refs=["GET:/api/orders"],
            evidence_refs=["ev:wire:002"],
            remediation=Remediation(summary="Check auth", guidance="Audit middleware"),
            unresolved_blocker="Pending independent verification",
        )

    def test_01_projection_purity_strictly_forbids_state_mutation(self) -> None:
        """【投影纯度 1】双零铁律：project_all() 落盘期间严禁就地篡改 findings、run 或 ledger 状态"""
        findings = [self.confirmed_finding, self.candidate_finding]
        findings_before = copy.deepcopy([f.to_dict() for f in findings])
        run_before = copy.deepcopy(self.run.to_dict())
        ledger_before = copy.deepcopy(self.ledger.to_dict())

        projector = ReportProjector(run=self.run, ledger=self.ledger, findings=findings)
        with tempfile.TemporaryDirectory() as tmpdir:
            projector.project_all(tmpdir)

        # 断言所有输入事实在投影前后 100% 状态不可变
        findings_after = [f.to_dict() for f in findings]
        run_after = self.run.to_dict()
        ledger_after = self.ledger.to_dict()

        self.assertEqual(findings_before, findings_after, "投影生成器严禁篡改输入 FindingRecord 状态")
        self.assertEqual(run_before, run_after, "投影生成器严禁篡改输入 ResearchRun 状态")
        self.assertEqual(ledger_before, ledger_after, "投影生成器严禁篡改输入 CoverageLedger 状态")

    def test_02_projector_strictly_rejects_schema_invalid_findings_at_init(self) -> None:
        """【投影纯度 2】前置门禁防御：构造期拦截未通过 Schema 审计的脏样本，防止带毒投影"""
        bad_finding = copy.deepcopy(self.confirmed_finding)
        # 破坏契约：已 CONFIRMED 却缺失 severity
        bad_dict = bad_finding.to_dict()
        bad_dict["severity"] = None

        with self.assertRaises((FindingSchemaError, ValueError)):
            ReportProjector(run=self.run, ledger=self.ledger, findings=[FindingRecord.from_dict(bad_dict)])

    def test_03_sarif_and_bounty_strictly_isolate_unverified_candidates(self) -> None:
        """【标准合规 1】存疑项目绝对物理隔离：SARIF 与 BOUNTY-SUBMISSION 严禁包含 NEEDS_VALIDATION 发现"""
        findings = [self.confirmed_finding, self.candidate_finding]
        projector = ReportProjector(run=self.run, ledger=self.ledger, findings=findings)

        # 1. 检验 SARIF 结果
        sarif_doc = json.loads(projector.render_sarif_json())
        sarif_results = sarif_doc["runs"][0]["results"]
        self.assertEqual(len(sarif_results), 1, "SARIF 国际交换报告严禁泄露未实锤的存疑项目")
        self.assertEqual(sarif_results[0]["ruleId"], self.confirmed_finding.fingerprint)

        # 2. 检验法定赏金提交报告
        bounty_md = projector.render_bounty_submission_md()
        self.assertIn(self.confirmed_finding.title, bounty_md)
        self.assertNotIn(self.candidate_finding.title, bounty_md, "Bug Bounty 商业报告严禁倾倒未实锤线索")

    def test_04_projector_must_export_openvex_json_in_deliverables(self) -> None:
        """【RED 核心缺口】ReportProjector 必须具备 render_openvex_json 并落盘 openvex_json 交付物"""
        findings = [self.confirmed_finding]
        projector = ReportProjector(run=self.run, ledger=self.ledger, findings=findings)

        # 断言投影器必须具备 render_openvex_json 方法
        self.assertTrue(
            hasattr(projector, "render_openvex_json"),
            "RED: ReportProjector 缺失 render_openvex_json() 国际标准导出方法",
        )

        with tempfile.TemporaryDirectory() as tmpdir:
            deliverables = projector.project_all(tmpdir)
            # 断言一键交付产物清单中必须包含 openvex_json
            self.assertIn(
                "openvex_json",
                deliverables,
                "RED: project_all() 交付清单中缺失 openvex_json 国际漏洞声明文件",
            )
            self.assertTrue(deliverables["openvex_json"].exists())

    def test_05_exported_openvex_conforms_to_openssf_v020_standard(self) -> None:
        """【RED 核心缺口】导出的 openvex_json 必须 100% 契合 OpenSSF OpenVEX 0.2.0 规范"""
        findings = [self.confirmed_finding]
        projector = ReportProjector(run=self.run, ledger=self.ledger, findings=findings)

        if not hasattr(projector, "render_openvex_json"):
            self.fail("RED: 投影器未实现 render_openvex_json，无法核验 OpenVEX Schema")

        vex_text = projector.render_openvex_json()
        doc = json.loads(vex_text)

        self.assertEqual(doc.get("@context"), "https://openvex.dev/ns/v0.2.0")
        self.assertIn("@id", doc)
        self.assertGreaterEqual(len(doc.get("statements", [])), 1)

        stmt = doc["statements"][0]
        self.assertEqual(stmt.get("status"), "affected")
        self.assertNotIn("justification", stmt, "affected 漏洞实体法定禁止携带 justification 字段")
