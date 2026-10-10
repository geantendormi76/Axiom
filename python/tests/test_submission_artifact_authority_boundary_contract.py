# -*- coding: utf-8 -*-
"""
Axiom 交付物权威边界契约：ReportProjector / BountySubmissionPackage

审计三个生产事实（Authority Boundary）：

  事实 A：ReportProjector 是只读事实投影器。
          它只依据 FindingRecord.verdict == CONFIRMED 生成 BOUNTY-SUBMISSION.md；
          NEEDS_VALIDATION / REJECTED 不产生赏金交付物。

  事实 B：BountyEligibilityGate.evaluate() 只读 FindingRecord，
          不改变其 verdict（两权分立）。

  事实 C：CONFIRMED 但 bounty_res.is_eligible=False 的 Finding，
          明确不被标记为 eligible；当前架构下投影器仍按 verdict==CONFIRMED
          将其投影进交付物（投影器门控于 verdict，不读取 is_eligible）。

  事实 E：CONFIRMED 发现必须带非空 trace + evidence_refs。
          该约束由 ReportProjector.__init__ 内联的
          FindingSchemaValidator.assert_valid() 强制执行；
          缺 evidence/trace 的 CONFIRMED finding 无法通过投影器权威校验，
          因而不生成合法 submission。

本文件只读审计、不修改生产代码；所有测试离线，
不访问公网、不解析 DNS、不建立 socket、不执行真实 curl/socket/subprocess；
使用 tempfile.TemporaryDirectory 落盘，内存 FindingRecord，fake bounty fingerprint set。
"""

import tempfile
import unittest
from pathlib import Path

from axiom.brain.scope import ResearchScope
from axiom.findings.models import (
    FindingRecord,
    FindingSchemaError,
    FindingSchemaValidator,
    Remediation,
    Severity,
    TraceStep,
    VerificationSummary,
    Verdict,
)
from axiom.gates.bounty_eligibility import (
    BountyEligibilityGate,
    BountyEligibilityStatus,
)
from axiom.reporting.models import (
    CoverageLedger,
    ResearchRun,
    RunStatus,
)
from axiom.reporting.projector import EndpointIR, ReportProjector


class SubmissionArtifactAuthorityBoundaryContractTests(unittest.TestCase):
    """ReportProjector / BountySubmissionPackage 权威边界契约。"""

    def setUp(self) -> None:
        self.scope_in = ResearchScope(target_domain="ikuai8.com", excluded_paths=[])
        self.scope_out = ResearchScope(
            target_domain="ikuai8.com", excluded_paths=["/api/v1/users"]
        )

    # ------------------------------------------------------------------
    # 构造器
    # ------------------------------------------------------------------
    @staticmethod
    def _run() -> ResearchRun:
        return ResearchRun(
            run_id="RUN-11",
            target_root="ikuai8.com",
            scope=ResearchScope(target_domain="ikuai8.com"),
            status=RunStatus.COMPLETED,
        )

    @staticmethod
    def _ledger() -> CoverageLedger:
        return CoverageLedger(run_id="RUN-11")

    @staticmethod
    def _confirmed_finding(
        path="/api/v1/orders/99901",
        poc="curl -s -i 'https://api.example.test/api/v1/orders/99901'",
        fingerprint="fp:authorization:orders_service:abc12345",
        severity=Severity.HIGH,
        trace=None,
        evidence_refs=None,
    ):
        return FindingRecord(
            finding_id=f"FINDING-{fingerprint}",
            verdict=Verdict.CONFIRMED,
            fingerprint=fingerprint,
            title="BOLA: 订单导出端点跨租户越权泄露",
            description="攻击者可通过遍历 order_id 窃取其他企业租户敏感订单详情",
            root_cause="服务端控制器缺少租户属主校验",
            severity=severity,
            poc_code=poc,
            endpoint_refs=["GET:" + path],
            evidence_refs=evidence_refs if evidence_refs is not None else ["ev:phys:99901"],
            remediation=Remediation(
                summary="增加属主鉴权",
                guidance="校验 order.tenant_id == caller.tenant_id",
            ),
            verification=VerificationSummary(
                independent_verified=True,
                verifier_id="fresh-verifier-prime",
                verdict="VERIFIED",
            ),
            trace=(
                [TraceStep("entry", "routes/orders.js", 42, "exportOrder", "调用入口")]
                if trace is None
                else trace
            ),
        )

    # ------------------------------------------------------------------
    # 事实 A / test_01：CONFIRMED 生成 BOUNTY-SUBMISSION.md
    # ------------------------------------------------------------------
    def test_01_confirmed_finding_projects_submission_artifact(self) -> None:
        """【事实 A】CONFIRMED finding 可生成 BOUNTY-SUBMISSION.md 交付物。"""
        finding = self._confirmed_finding()

        projector = ReportProjector(
            run=self._run(), ledger=self._ledger(), findings=[finding]
        )

        with tempfile.TemporaryDirectory() as tmpdir:
            out = Path(tmpdir)
            pkg_path = out / "BOUNTY-SUBMISSION.md"
            pkg_path.write_text(
                projector.render_bounty_submission_md(), encoding="utf-8"
            )

            self.assertTrue(pkg_path.exists())
            self.assertGreater(pkg_path.stat().st_size, 0)
            content = pkg_path.read_text(encoding="utf-8")
            self.assertIn("Bug Bounty Submission Dossier", content)
            self.assertIn(finding.title, content)

    # ------------------------------------------------------------------
    # 事实 A / test_02：NEEDS_VALIDATION 不生成 bounty submission
    # ------------------------------------------------------------------
    def test_02_needs_validation_finding_never_projects_submission(self) -> None:
        """【事实 A】NEEDS_VALIDATION finding 不产生赏金交付物（空档 dossier）。"""
        needs_validation = FindingRecord(
            finding_id="FINDING-NV-001",
            verdict=Verdict.NEEDS_VALIDATION,
            fingerprint="fp:authorization:needs_validation:000",
            title="待复核候选",
            description="证据尚待独立复核",
            root_cause="服务端控制器缺少租户属主校验",
            evidence_refs=["ev:phys:pending"],
            unresolved_blocker="Pending independent fresh verification",
            verification=VerificationSummary(independent_verified=False),
            trace=[TraceStep("entry", "routes/orders.js", 42, "exportOrder", "调用入口")],
        )

        projector = ReportProjector(
            run=self._run(), ledger=self._ledger(), findings=[needs_validation]
        )

        content = projector.render_bounty_submission_md()

        self.assertIn("No promotable vulnerabilities were confirmed", content)
        self.assertNotIn(needs_validation.title, content)

    # ------------------------------------------------------------------
    # 事实 C / test_03：CONFIRMED + REJECTED_OUT_OF_SCOPE 显式记录当前行为
    # ------------------------------------------------------------------
    def test_03_ineligible_confirmed_finding_behavior_is_explicit(self) -> None:
        """【事实 C】CONFIRMED 但 is_eligible=False 的 finding 明确不被标记为 eligible。

        当前架构行为（不假设生产会改变）：
          - BountyEligibilityGate 返回 REJECTED_OUT_OF_SCOPE / is_eligible=False；
          - ReportProjector 仅依据 verdict==CONFIRMED 投影，仍将该 finding 包含进交付物。
        本测试同时固定这两点，显式记录「资格闸」与「投影器」门控条件的解耦。
        """
        finding = self._confirmed_finding(path="/api/v1/users/export")

        # 资格闸：明确 ineligible
        result = BountyEligibilityGate.evaluate(
            finding, scope=self.scope_out, known_fingerprints=set()
        )
        self.assertFalse(result.is_eligible)
        self.assertEqual(
            result.status, BountyEligibilityStatus.REJECTED_OUT_OF_SCOPE
        )

        # 投影器：门控于 verdict==CONFIRMED（非 is_eligible），仍投影该 finding
        projector = ReportProjector(
            run=self._run(), ledger=self._ledger(), findings=[finding]
        )
        content = projector.render_bounty_submission_md()
        self.assertIn("Bug Bounty Submission Dossier", content)
        self.assertIn(finding.title, content)

    # ------------------------------------------------------------------
    # 事实 B / test_04：evaluate 不改变 verdict
    # ------------------------------------------------------------------
    def test_04_bounty_gate_does_not_mutate_verdict(self) -> None:
        """【事实 B】BountyEligibilityGate.evaluate() 前后 verdict 保持不变。"""
        finding = self._confirmed_finding()
        before = finding.verdict

        BountyEligibilityGate.evaluate(
            finding, scope=self.scope_in, known_fingerprints=set()
        )

        self.assertEqual(finding.verdict, before)
        self.assertIs(finding.verdict, Verdict.CONFIRMED)

    # ------------------------------------------------------------------
    # 事实 E / test_05：submission 要求 CONFIRMED 证据（schema 门控）
    # ------------------------------------------------------------------
    def test_05_submission_package_requires_confirmed_evidence(self) -> None:
        """【事实 E】CONFIRMED finding 缺 evidence/trace 无法生成合法 submission。

        生产执行路径：ReportProjector.__init__ 对每条 finding 执行
        FindingSchemaValidator.assert_valid()。CONFIRMED 的严格 Schema 要求
        trace 与 evidence_refs 均非空；缺其一即抛 FindingSchemaError，
        投影器无法构造，因而不生成合法 submission。
        """
        missing_evidence = self._confirmed_finding(trace=[], evidence_refs=[])

        # 1) 严格 Schema 显式拒绝：trace 与 evidence_refs 均缺失
        schema_errors = FindingSchemaValidator.validate(missing_evidence.to_dict())
        self.assertTrue(
            schema_errors,
            "缺 evidence/trace 的 CONFIRMED 应被严格 Schema 拒绝",
        )
        self.assertTrue(
            any("trace" in err.lower() for err in schema_errors),
            "schema 必须声明 CONFIRMED 需提供非空 trace",
        )
        self.assertTrue(
            any("evidence" in err.lower() for err in schema_errors),
            "schema 必须声明 CONFIRMED 需引用至少一条证据",
        )

        # 2) 投影器构造即抛 FindingSchemaError（在写入任何交付物之前）
        with self.assertRaises(FindingSchemaError):
            ReportProjector(
                run=self._run(),
                ledger=self._ledger(),
                findings=[missing_evidence],
            )

        # 3) 对照：带完整 evidence/trace 的 CONFIRMED finding 可正常投影
        full = self._confirmed_finding()
        projector = ReportProjector(
            run=self._run(), ledger=self._ledger(), findings=[full]
        )
        self.assertIn(full.title, projector.render_bounty_submission_md())


if __name__ == "__main__":
    unittest.main()
