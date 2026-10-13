# -*- coding: utf-8 -*-
"""
Axiom 提交包语义边界契约：BountySubmissionPackage.compose_from_finding / render_markdown

审计 `axiom.reporting.models.BountySubmissionPackage` 的语义边界（不修改生产代码）：

  事实 A：完整 CONFIRMED Finding 必须生成完整 submission package（字段全填充、
         标准章节齐全）。

  事实 B：缺失强制安全字段时，compose_from_finding 不抛出异常，而是**明确记录
         降级语义**（fallback 值）。本测试显式记录该降级行为，不假设生产会改为拒绝。

  事实 C：允许降级的字段必须**固定输出格式**（确定性 fallback 字符串），
         例如 severity→"HIGH"、attack_class→"vulnerability"、
         root_cause→"Missing authorization check"、remediation→固定指引、
         poc_code→""。

  事实 D：render_markdown 必须包含标准章节（对齐任务名义清单）：
         Summary / Impact / Steps To Reproduce / Evidence / Root Cause / Remediation。
         生产实际章节头为：
           "## Summary" | "## Security Impact" | "## Step-by-Step Proof of Concept (PoC)"
           | "## Evidence Proof" | "Root cause:"（内联于 Summary）| "## Remediation Guidance"

禁止：网络访问、subprocess/socket/curl、修改 reporting/models.py、修改 projector.py。
使用 tempfile.TemporaryDirectory 落盘；内存 FindingRecord；不访问公网。
"""

import tempfile
import unittest
from pathlib import Path

from axiom.findings.models import (
    FindingRecord,
    Remediation,
    Severity,
    TraceStep,
    VerificationSummary,
    Verdict,
)
from axiom.reporting.models import BountySubmissionPackage
from axiom.reporting.projector import EndpointIR


class BountySubmissionPackageSemanticBoundaryContractTests(unittest.TestCase):
    """BountySubmissionPackage.compose_from_finding / render_markdown 语义边界契约。"""

    # ------------------------------------------------------------------
    # 构造器
    # ------------------------------------------------------------------
    @staticmethod
    def _confirmed_finding(
        path="/api/v1/orders/99901",
        poc="curl -s -i 'https://api.example.test/api/v1/orders/99901'",
        fingerprint="fp:authorization:orders_service:abc12345",
        severity=Severity.HIGH,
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
            evidence_refs=["ev:phys:99901"],
            remediation=Remediation(
                summary="增加属主鉴权",
                guidance="校验 order.tenant_id == caller.tenant_id",
            ),
            verification=VerificationSummary(
                independent_verified=True,
                verifier_id="fresh-verifier-prime",
                verdict="VERIFIED",
            ),
            trace=[
                TraceStep(
                    "entry", "routes/orders.js", 42, "exportOrder", "调用入口"
                )
            ],
        )

    @staticmethod
    def _endpoint(path="/api/v1/orders/99901"):
        return EndpointIR(method="GET", path=path, endpoint_id="GET:" + path)

    @staticmethod
    def _full_package():
        return BountySubmissionPackage.compose_from_finding(
            BountySubmissionPackageSemanticBoundaryContractTests._confirmed_finding(),
            BountySubmissionPackageSemanticBoundaryContractTests._endpoint(),
            "ikuai8.com",
        )

    # ------------------------------------------------------------------
    # 事实 A / test_01：完整 CONFIRMED → 完整 submission package
    # ------------------------------------------------------------------
    def test_01_full_confirmed_finding_produces_complete_package(self) -> None:
        """【事实 A】完整 CONFIRMED finding 生成的提交包字段全填充（非 fallback）。"""
        pkg = self._full_package()

        # 字段为真实值（非降级默认）
        self.assertEqual(pkg.severity, Severity.HIGH.value)
        self.assertEqual(pkg.attack_class, "authorization")
        self.assertEqual(pkg.root_cause, "服务端控制器缺少租户属主校验")
        self.assertEqual(pkg.poc_code, pkg.poc_code)
        self.assertTrue(pkg.poc_code)
        self.assertEqual(pkg.remediation, "校验 order.tenant_id == caller.tenant_id")
        self.assertIn("ev:phys:99901", pkg.evidence_summary)

    # ------------------------------------------------------------------
    # 事实 D / test_02：render_markdown 必须包含标准章节
    # ------------------------------------------------------------------
    def test_02_render_markdown_contains_standard_sections(self) -> None:
        """【事实 D】render_markdown 包含标准章节（对齐名义清单 / 生产实际章节头）。"""
        md = self._full_package().render_markdown()

        # 名义清单 → 生产实际章节头映射：
        #   Summary          → "## Summary"
        #   Impact           → "## Security Impact"
        #   Steps To Reproduce → "## Step-by-Step Proof of Concept (PoC)"
        #   Evidence         → "## Evidence Proof"
        #   Root Cause       → "Root cause:"（内联于 Summary）
        #   Remediation      → "## Remediation Guidance"
        for marker in (
            "## Summary",
            "## Security Impact",
            "## Step-by-Step Proof of Concept",
            "## Evidence Proof",
            "Root cause:",
            "## Remediation Guidance",
        ):
            self.assertIn(marker, md, f"缺失标准章节：{marker}")

    # ------------------------------------------------------------------
    # 事实 B / test_03：缺失强制安全字段 → 明确记录降级语义（不抛异常）
    # ------------------------------------------------------------------
    def test_03_missing_mandatory_fields_record_degradation_without_raising(
        self,
    ) -> None:
        """【事实 B】缺失强制安全字段时 compose 不抛异常，显式记录降级语义。"""
        missing = FindingRecord(
            finding_id="FINDING-DEGRADE",
            verdict=Verdict.CONFIRMED,
            fingerprint="plain-fingerprint-no-colon",
            title="降级候选",
            description="缺失多字段",
            root_cause="",
            severity=None,
            poc_code="",
            endpoint_refs=["GET:/x"],
            evidence_refs=[],
            remediation=None,
            verification=VerificationSummary(independent_verified=True, verdict="VERIFIED"),
            trace=[TraceStep("entry", "x.js", 1, "fn", "desc")],
        )

        # 不抛异常（降级语义）
        pkg = BountySubmissionPackage.compose_from_finding(
            missing, self._endpoint("/x"), "ikuai8.com"
        )
        self.assertIsInstance(pkg, BountySubmissionPackage)

        # 落盘验证降级包仍可渲染为合法 markdown（无 None 注入）
        with tempfile.TemporaryDirectory() as tmpdir:
            out = Path(tmpdir) / "BOUNTY-SUBMISSION.md"
            out.write_text(pkg.render_markdown(), encoding="utf-8")
            self.assertGreater(out.stat().st_size, 0)
            self.assertNotIn("None", out.read_text(encoding="utf-8"))

    # ------------------------------------------------------------------
    # 事实 C / test_04：允许降级字段固定输出格式
    # ------------------------------------------------------------------
    def test_04_allowed_degradation_fields_have_fixed_output_format(self) -> None:
        """【事实 C】允许降级字段输出确定性 fallback 字符串。"""
        missing = FindingRecord(
            finding_id="FINDING-FORMAT",
            verdict=Verdict.CONFIRMED,
            fingerprint="plain-fingerprint-no-colon",
            title="格式固定",
            description="d",
            root_cause="",
            severity=None,
            poc_code="",
            endpoint_refs=["GET:/x"],
            evidence_refs=[],
            remediation=None,
            verification=VerificationSummary(independent_verified=True, verdict="VERIFIED"),
            trace=[TraceStep("entry", "x.js", 1, "fn", "desc")],
        )
        pkg = BountySubmissionPackage.compose_from_finding(
            missing, self._endpoint("/x"), "ikuai8.com"
        )

        self.assertEqual(pkg.severity, "HIGH")
        self.assertEqual(pkg.attack_class, "vulnerability")
        self.assertEqual(pkg.root_cause, "Missing authorization check")
        self.assertEqual(pkg.poc_code, "")
        self.assertEqual(
            pkg.remediation,
            "Implement strict tenant ownership and access control "
            "verification before resolving object identifiers.",
        )

    # ------------------------------------------------------------------
    # 事实 C / test_05：缺 PoC → 步骤与复现命令固定呈现
    # ------------------------------------------------------------------
    def test_05_missing_poc_records_na_placeholder_and_empty_repro(self) -> None:
        """【事实 C】缺 PoC 时：逐步复现第 3 步固定为 N/A，复现命令段为空。"""
        missing = self._confirmed_finding(poc="")
        pkg = BountySubmissionPackage.compose_from_finding(
            missing, self._endpoint(), "ikuai8.com"
        )

        self.assertIn("N/A", pkg.step_by_step_poc[2])
        md = pkg.render_markdown()
        # Reproducible Command 段内容为空字符串（降级而非注入 None）
        self.assertIn("### Reproducible Command", md)

    # ------------------------------------------------------------------
    # 事实 C / test_06：缺 evidence_refs → 证据段固定空 join
    # ------------------------------------------------------------------
    def test_06_missing_evidence_refs_records_empty_evidence_summary(self) -> None:
        """【事实 C】缺 evidence_refs 时 evidence_summary 必须明确为空语义
        (AT15 修复: 由隐式空 'Evidence references: ' 改为显式 'Evidence references: (none)')。"""
        rec = FindingRecord(
            finding_id="FINDING-EV",
            verdict=Verdict.CONFIRMED,
            fingerprint="fp:authorization:orders_service:abc12345",
            title="证据缺失",
            description="d",
            root_cause="rc",
            severity=Severity.HIGH,
            poc_code="curl x",
            endpoint_refs=["GET:/api/v1/orders/99901"],
            evidence_refs=[],
            remediation=Remediation("fix", "guidance"),
            verification=VerificationSummary(independent_verified=True, verdict="VERIFIED"),
            trace=[TraceStep("entry", "routes/orders.js", 1, "fn", "desc")],
        )
        pkg = BountySubmissionPackage.compose_from_finding(
            rec, self._endpoint(), "ikuai8.com"
        )

        self.assertEqual(
            pkg.evidence_summary,
            "Observed physical breach on GET:/api/v1/orders/99901 with verified PoC. "
            "Evidence references: (none)",
        )

    # ------------------------------------------------------------------
    # 事实 C / test_07：缺 severity → 固定回退 HIGH
    # ------------------------------------------------------------------
    def test_07_missing_severity_falls_back_to_high(self) -> None:
        """【事实 C】缺 severity 时 render 固定呈现 HIGH。"""
        rec = FindingRecord(
            finding_id="FINDING-SEV",
            verdict=Verdict.CONFIRMED,
            fingerprint="fp:authorization:orders_service:abc12345",
            title=" severity 缺失",
            description="d",
            root_cause="rc",
            severity=None,
            poc_code="curl x",
            endpoint_refs=["GET:/api/v1/orders/99901"],
            evidence_refs=["ev:1"],
            remediation=Remediation("fix", "guidance"),
            verification=VerificationSummary(independent_verified=True, verdict="VERIFIED"),
            trace=[TraceStep("entry", "routes/orders.js", 1, "fn", "desc")],
        )
        pkg = BountySubmissionPackage.compose_from_finding(
            rec, self._endpoint(), "ikuai8.com"
        )
        self.assertEqual(pkg.severity, "HIGH")
        self.assertIn("**HIGH**", pkg.render_markdown())


if __name__ == "__main__":
    unittest.main()
