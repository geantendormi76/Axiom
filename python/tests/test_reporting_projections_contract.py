# -*- coding: utf-8 -*-
"""
Axiom Stage 8-B: 权威战报投影器 (Report Projector) 契约测试
验证全量 7 大正交交付物生成、OASIS SARIF 2.1.0 标准遵循与可复现 PoC 渲染
"""
import json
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
    BountySubmissionPackage,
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
            self.assertEqual(len(out_files), 8)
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


def _fake_handoff_result(status: str, finding=None, package=None) -> "Any":
    """合成 CanarySubmissionReviewHandoffResult，携带合法 BountySubmissionPackage。

    - package 未传：report_pkg 为真实 compose_from_finding 产物（非伪造对象）。
    - package 传入：report_pkg 即为该指定对象，供身份断言测试（不变量 3）。
    submission_package.package 供 projector 在生产审核模式直接复用；状态由 status 控制。
    """
    from axiom.brain.canary_submission_review_handoff_integration import (
        CanarySubmissionReviewHandoffResult,
    )
    from axiom.brain.canary_submission_package_integration import (
        CanarySubmissionPackage,
        SUBMISSION_PACKAGE_READY,
    )
    from axiom.reporting.models import BountySubmissionPackage
    from axiom.ast.models import EndpointIR

    evidence_id = "evidence-uuid-01"
    target_identity = "GET:/api/v1/orders/1001"
    if finding is not None:
        evidence_id = finding.evidence_refs[0] if finding.evidence_refs else evidence_id
        target_identity = finding.endpoint_refs[0] if finding.endpoint_refs else target_identity
    dummy_ep = EndpointIR(method="GET", path=target_identity, endpoint_id=target_identity)
    if package is not None:
        report_pkg = package
    elif finding is not None:
        report_pkg = BountySubmissionPackage.compose_from_finding(
            finding=finding, endpoint=dummy_ep, target_scope="target.local",
        )
    else:
        report_pkg = None
    submission_package = CanarySubmissionPackage(
        evidence_id=evidence_id,
        target_identity=target_identity,
        scope="target.local",
        package_status=SUBMISSION_PACKAGE_READY,
        package=report_pkg,
        reason="test handoff",
    )
    return CanarySubmissionReviewHandoffResult(
        handoff_status=status,
        submission_package=submission_package,
        evidence_id=evidence_id,
        target_identity=target_identity,
        scope="target.local",
        reason="test handoff",
    )


class SubmissionHandoffControlContractTests(unittest.TestCase):
    """人工审核交接边界对 BOUNTY-SUBMISSION.md 输出的逐 Finding 控制契约。

    覆盖：
      - BLOCK 提交包 → 不生成或放行该 Finding 的草稿（测试 3）。
      - HUMAN_REVIEW_REQUIRED → 生成待审核草稿，且不视为已批准（测试 2、4）。
      - 某 Finding 草稿被阻断时，其他合法报告不受影响（测试 5）。
      - projector 的 handoff 控制不伪造对象（测试 6）。
    """

    def setUp(self) -> None:
        self.run = ResearchRun(
            run_id="RUN-HANDOFF",
            target_root="target.local",
            scope=ResearchScope(target_domain="target.local"),
            status=RunStatus.COMPLETED,
        )
        self.ledger = CoverageLedger(run_id="RUN-HANDOFF")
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
        self.sample_poc = "curl -s -i -X GET 'https://target.local/api/v1/orders/1001'"
        self.finding_confirmed = FindingRecord.from_candidate(
            candidate=cand,
            run_id="RUN-HANDOFF",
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
        verifier = IndependentVerifier(verifier_id="verifier-handoff-test")
        verifier.verify(self.finding_confirmed, originator_id="hunter-01")

    def _projector(self, handoff_map=None, findings=None):
        return ReportProjector(
            run=self.run,
            ledger=self.ledger,
            findings=findings if findings is not None else [self.finding_confirmed],
            submission_handoff_results=handoff_map,
        )

    def _second_confirmed_finding(self) -> FindingRecord:
        """构造第二个独立确证 Finding（供 BLOCK 仅阻断该 Finding 草稿测试）。

        与 self.finding_confirmed 正交（不同 title / evidence / endpoint）。
        """
        fp = CandidateFingerprint.from_factors(
            CanonicalFactors(
                attack_class="injection",
                boundary="input_validation",
                sink_component="search_service",
                missing_control="missing_url_allowlist",
            )
        )
        cand = Candidate(
            fingerprint=fp,
            title="SSRF in Search Service",
            description="Server-side request forgery via remote fetch",
            claimed_root_cause="No URL allowlist",
            endpoint_refs=["GET:/api/v1/search"],
            coverage_refs=["api-search-injection"],
            trace=[
                TraceStep(
                    step_type="sink",
                    file_path="routes/search.js",
                    line=15,
                    scope="search",
                    description="Fetches remote URL without allowlist",
                )
            ],
            evidence_refs=["evidence-uuid-02"],
        )
        finding = FindingRecord.from_candidate(
            candidate=cand,
            run_id="RUN-HANDOFF",
            verdict=Verdict.CONFIRMED,
            severity=Severity.HIGH,
            root_cause="No URL allowlist on remote fetch",
            execution=ExecutionRecord(
                status_code=200,
                method="GET",
                url="https://target.local/api/v1/search",
                response_summary='{"result": "x"}',
            ),
            remediation=Remediation(
                summary="Add URL allowlist",
                guidance="Validate remote URL against allowlist",
            ),
            poc_code="curl -s -i -X GET 'https://target.local/api/v1/search'",
        )
        verifier = IndependentVerifier(verifier_id="verifier-handoff-test")
        verifier.verify(finding, originator_id="hunter-01")
        return finding

    def test_block_package_no_draft(self) -> None:
        """BLOCK 提交包：不得为该 Finding 生成或放行草稿（测试 3）。"""
        from axiom.brain.canary_submission_review_handoff_integration import (
            SUBMISSION_REVIEW_HANDOFF_BLOCKED,
        )
        projector = self._projector(
            {self.finding_confirmed.fingerprint: _fake_handoff_result(SUBMISSION_REVIEW_HANDOFF_BLOCKED, self.finding_confirmed)}
        )
        md = projector.render_bounty_submission_md()
        self.assertNotIn(f"## Finding #1: {self.finding_confirmed.title}", md)
        self.assertIn("blocked by the human-review handoff boundary", md)

    def test_human_review_required_generates_pending_draft(self) -> None:
        """HUMAN_REVIEW_REQUIRED：生成待审核草稿，且不视为已批准（测试 2、4）。"""
        from axiom.brain.canary_submission_review_handoff_integration import (
            SUBMISSION_REVIEW_HANDOFF_REQUIRED,
        )
        projector = self._projector(
            {self.finding_confirmed.fingerprint: _fake_handoff_result(SUBMISSION_REVIEW_HANDOFF_REQUIRED, self.finding_confirmed)}
        )
        md = projector.render_bounty_submission_md()
        self.assertIn(f"## Finding #1: {self.finding_confirmed.title}", md)
        self.assertIn(self.sample_poc, md)
        # 不出现任何虚构批准状态：HUMAN_REVIEW_REQUIRED 不得被当成已批准
        self.assertNotIn("HUMAN_APPROVED", md)
        self.assertNotIn("ALLOW", md)

    def test_other_projections_survive_block(self) -> None:
        """某 Finding 的赏金草稿被阻断时，其他合法报告不受影响（测试 5）。"""
        from axiom.brain.canary_submission_review_handoff_integration import (
            SUBMISSION_REVIEW_HANDOFF_BLOCKED,
        )
        with tempfile.TemporaryDirectory() as tmpdir:
            projector = self._projector(
                {self.finding_confirmed.fingerprint: _fake_handoff_result(SUBMISSION_REVIEW_HANDOFF_BLOCKED, self.finding_confirmed)}
            )
            out_files = projector.project_all(tmpdir)
            findings_json = json.loads(out_files["findings_json"].read_text(encoding="utf-8"))
            self.assertIn(self.finding_confirmed.fingerprint, json.dumps(findings_json))
            detail_md = out_files["findings_detail_md"].read_text(encoding="utf-8")
            self.assertIn(self.finding_confirmed.title, detail_md)
            # 但 BOUNTY-SUBMISSION.md 不含该发现的草稿
            bounty_md = out_files["bounty_submission_md"].read_text(encoding="utf-8")
            self.assertNotIn(f"## Finding #1: {self.finding_confirmed.title}", bounty_md)

    def test_no_faked_objects(self) -> None:
        """projector 的 handoff 控制不伪造对象：草稿由真实 Finding 衍生（测试 6）。"""
        from axiom.brain.canary_submission_review_handoff_integration import (
            SUBMISSION_REVIEW_HANDOFF_REQUIRED,
        )
        projector = self._projector(
            {self.finding_confirmed.fingerprint: _fake_handoff_result(SUBMISSION_REVIEW_HANDOFF_REQUIRED, self.finding_confirmed)}
        )
        md = projector.render_bounty_submission_md()
        # 草稿内容来自真实 Finding 的 PoC / 端点 / 根因（复用被审核的同一包）
        self.assertIn(self.sample_poc, md)
        self.assertIn("GET:/api/v1/orders/1001", md)
        self.assertIn("Missing owner check on order entity", md)

    def test_03_rendered_package_is_same_instance_as_submission_package(self) -> None:
        """【不变量 3】生产审核模式：最终渲染的 BountySubmissionPackage 与提交包内
        BountySubmissionPackage 为同一 Python 对象（身份一致，非仅内容相等）。

        通过 _SpyPackage 在 render_markdown 时捕获 self，断言渲染对象即
        handoff.submission_package.package（同一实例）。
        """
        from axiom.brain.canary_submission_review_handoff_integration import (
            SUBMISSION_REVIEW_HANDOFF_REQUIRED,
        )
        captured = {}

        class _SpyPackage(BountySubmissionPackage):
            def render_markdown(self) -> str:
                captured["pkg"] = self
                return super().render_markdown()

        real_pkg = _SpyPackage(
            title="Spy Package",
            severity="HIGH",
            asset="GET:/spy",
            endpoint="GET:/spy",
            attack_class="authorization",
            root_cause="spy root cause",
            poc_code="def spy(): pass",
            step_by_step_poc=["step 1"],
            security_impact="spy impact",
            remediation="spy remediation",
            evidence_summary="spy evidence",
            target_scope="GET:/spy",
            trace=[],
        )
        handoff = _fake_handoff_result(SUBMISSION_REVIEW_HANDOFF_REQUIRED, self.finding_confirmed, package=real_pkg)
        projector = self._projector({self.finding_confirmed.fingerprint: handoff})
        md = projector.render_bounty_submission_md()
        self.assertIn("Spy Package", md)
        self.assertIs(
            captured["pkg"],
            real_pkg,
            "rendered package must be the same instance as submission package.package",
        )

    def test_04_production_missing_handoff_blocks_without_increasing_count(self) -> None:
        """【不变量 4】生产审核模式下缺失交接 → 阻断该 Finding 草稿，且不增加放行计数。

        空 handoff_map（非 None）= 生产审核模式；该 Finding 无交接结果 = 缺失交接。
        """
        projector = self._projector({})
        md = projector.render_bounty_submission_md()
        # 标题存在，但该 Finding 草稿被阻断。
        self.assertIn("Bug Bounty Submission Dossier", md)
        self.assertNotIn(f"## Finding #1: {self.finding_confirmed.title}", md)
        # 放行计数为 0（缺失交接不得虚增计数）。
        self.assertIn("Cleared for Submission Draft: `0`", md)
        # 存在 none-cleared 状态块。
        self.assertIn("none are cleared for a bounty submission", md)

    def test_05_block_only_blocks_that_finding_draft(self) -> None:
        """【不变量 4】BLOCK 仅阻断该 Finding 的草稿，不阻断其他合法草稿。

        两个正交确证 Finding：#1 BLOCK，#2 HUMAN_REVIEW_REQUIRED → 仅 #2 生成草稿。
        """
        from axiom.brain.canary_submission_review_handoff_integration import (
            SUBMISSION_REVIEW_HANDOFF_BLOCKED,
            SUBMISSION_REVIEW_HANDOFF_REQUIRED,
        )
        second = self._second_confirmed_finding()
        projector = self._projector(
            {
                self.finding_confirmed.fingerprint: _fake_handoff_result(SUBMISSION_REVIEW_HANDOFF_BLOCKED, self.finding_confirmed),
                second.fingerprint: _fake_handoff_result(SUBMISSION_REVIEW_HANDOFF_REQUIRED, second),
            },
            findings=[self.finding_confirmed, second],
        )
        md = projector.render_bounty_submission_md()
        # BLOCK 的 Finding #1 草稿被阻断。
        self.assertNotIn(f"## Finding #1: {self.finding_confirmed.title}", md)
        # 合法 Finding #2 草稿仍生成。
        self.assertIn(f"## Finding #2: {second.title}", md)
        self.assertIn(second.poc_code, md)


if __name__ == "__main__":
    unittest.main()
