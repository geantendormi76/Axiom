# -*- coding: utf-8 -*-
"""
Axiom 真理链契约：PromotionGate → BountyEligibilityGate → Submission

本测试固定「单一晋级边产生 CONFIRMED 之后」的赏金资格闸 BountyEligibilityGate
的四条不可约化不变量，且仅通过真实实现（不 mock、不绕过 Gate）：

  1. scope mismatch rejection：端点路径命中 scope 排除黑名单 → REJECTED_OUT_OF_SCOPE
  2. duplicate fingerprint rejection：因果指纹已知 → REJECTED_DUPLICATE，且不污染 finding
  3. incomplete seven questions rejection：7-Question 任一未通过（缺 PoC / 危害不足）
     → 不 ELIGIBLE，且按 canonical precedence 返回对应拒绝态
  4. valid confirmed finding acceptance：100% 通过 7-Question → ELIGIBLE

两权分立铁律：BountyEligibilityGate 只判断资格，不得改动 FindingRecord 的
Verdict / Severity / 技术事实。

本文件不访问公网、不解析 DNS、不执行物理 curl；所有主机名/路径仅作字符串。
"""

import unittest

from axiom.brain.scope import ResearchScope
from axiom.findings.models import (
    FindingRecord,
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


class BountyEligibilityGateAfterPromotionChainContractTests(unittest.TestCase):
    """PromotionGate → BountyEligibilityGate 真理链契约。"""

    def setUp(self) -> None:
        # 全白名单 scope：路径不被排除，仅 target_domain 约束
        self.scope_in = ResearchScope(target_domain="ikuai8.com", excluded_paths=[])
        # 排除 /api/v1/users 前缀：命中即 out-of-scope
        self.scope_out = ResearchScope(
            target_domain="ikuai8.com", excluded_paths=["/api/v1/users"]
        )

    @staticmethod
    def _confirmed_finding(path, poc="curl -s -i 'https://api.example.test/x'",
                           fingerprint="fp:authorization:orders_service:abc12345"):
        """构造一条 100% 满足 7-Question 的 CONFIRMED FindingRecord（经 PromotionGate 晋级后）。"""
        return FindingRecord(
            finding_id=f"FINDING-{fingerprint}",
            verdict=Verdict.CONFIRMED,
            fingerprint=fingerprint,
            title="BOLA: 订单导出端点跨租户越权泄露",
            description="攻击者可通过遍历 order_id 窃取其他企业租户敏感订单详情",
            root_cause="服务端控制器缺少租户属主校验",
            severity=Severity.HIGH,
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
                    step_type="entrypoint",
                    file_path="routes/orders.js",
                    line=42,
                    scope="exportOrder",
                    description="调用入口",
                )
            ],
        )

    # ------------------------------------------------------------------
    # 不变量 4：valid confirmed finding acceptance (ELIGIBLE)
    # ------------------------------------------------------------------
    def test_01_valid_confirmed_finding_passes_all_seven_questions(self) -> None:
        """【受理】经 PromotionGate 晋级的 CONFIRMED finding，100% 通过 7-Question → ELIGIBLE。"""
        finding = self._confirmed_finding("/api/v1/orders/99901")

        res = BountyEligibilityGate.evaluate(finding, scope=self.scope_in)

        self.assertTrue(res.is_eligible)
        self.assertEqual(res.status, BountyEligibilityStatus.ELIGIBLE)
        self.assertTrue(res.checklist.all_passed())
        self.assertIn("100% 通过", res.rationale)

    # ------------------------------------------------------------------
    # 不变量 1：scope mismatch rejection (REJECTED_OUT_OF_SCOPE)
    # ------------------------------------------------------------------
    def test_02_scope_mismatch_rejected_before_seven_questions(self) -> None:
        """【范围越界】端点路径命中 scope 排除黑名单 → REJECTED_OUT_OF_SCOPE。

        对应生产 precedence：Q1 IsInScope 在 canonical 拒绝顺序中优先于
        duplicate / poc / verification / impact，先于一切资格核验即阻断提交。
        """
        finding = self._confirmed_finding("/api/v1/users/export")

        res = BountyEligibilityGate.evaluate(finding, scope=self.scope_out)

        self.assertFalse(res.is_eligible)
        self.assertEqual(res.status, BountyEligibilityStatus.REJECTED_OUT_OF_SCOPE)
        self.assertFalse(res.checklist.is_in_scope)

    # ------------------------------------------------------------------
    # 不变量 2：duplicate fingerprint rejection (REJECTED_DUPLICATE)
    # ------------------------------------------------------------------
    def test_03_duplicate_fingerprint_rejected_without_mutating_finding(self) -> None:
        """【重复上报】因果指纹存在于已知底账 → REJECTED_DUPLICATE，且不污染 finding。"""
        finding = self._confirmed_finding("/api/v1/orders/99901")
        known_fps = {"fp:authorization:orders_service:abc12345"}

        res = BountyEligibilityGate.evaluate(
            finding, scope=self.scope_in, known_fingerprints=known_fps
        )

        self.assertFalse(res.is_eligible)
        self.assertEqual(res.status, BountyEligibilityStatus.REJECTED_DUPLICATE)
        self.assertFalse(res.checklist.is_novel)

        # 两权分立：技术事实不得被 bounty eligibility 污染。
        self.assertEqual(finding.verdict, Verdict.CONFIRMED)
        self.assertEqual(finding.severity, Severity.HIGH)

    # ------------------------------------------------------------------
    # 不变量 3：incomplete seven questions rejection (canonical precedence)
    # ------------------------------------------------------------------
    def test_04_missing_poc_blocks_submission(self) -> None:
        """【7-Question 未完成 Q3】缺 PoC → REJECTED_NO_POC（不 ELIGIBLE）。"""
        finding = self._confirmed_finding("/api/v1/orders/99901", poc="")

        res = BountyEligibilityGate.evaluate(finding, scope=self.scope_in)

        self.assertFalse(res.is_eligible)
        self.assertEqual(res.status, BountyEligibilityStatus.REJECTED_NO_POC)
        self.assertFalse(res.checklist.has_working_poc)

    def test_05_insufficient_impact_blocks_submission(self) -> None:
        """【7-Question 未完成 Q2/Q7】LOW severity（无实质危害）→ REJECTED_INSUFFICIENT_IMPACT。"""
        finding = FindingRecord(
            finding_id="FINDING-LOW-IMPACT",
            verdict=Verdict.CONFIRMED,
            fingerprint="fp:authorization:low_service:999",
            title="信息泄露",
            description="描述",
            root_cause="根因",
            severity=Severity.LOW,  # 低于提交门槛
            poc_code="curl x",
            endpoint_refs=["GET:/api/v1/orders/99901"],
            evidence_refs=["ev:1"],
            remediation=Remediation("修复", "指引"),
            verification=VerificationSummary(
                independent_verified=True, verdict="VERIFIED"
            ),
            trace=[TraceStep("entry", "routes/orders.js", 1, "fn", "desc")],
        )

        res = BountyEligibilityGate.evaluate(finding, scope=self.scope_in)

        self.assertFalse(res.is_eligible)
        self.assertEqual(
            res.status, BountyEligibilityStatus.REJECTED_INSUFFICIENT_IMPACT
        )
        self.assertFalse(res.checklist.has_concrete_impact)

    def test_06_not_confirmed_cannot_enter_bounty_gate(self) -> None:
        """【晋级前置】非 CONFIRMED 的 finding 不得进入赏金资格闸 → REJECTED_NOT_CONFIRMED。

        固定 PromotionGate → BountyEligibilityGate 的有向边：仅 CONFIRMED 可被评估。
        """
        finding = self._confirmed_finding("/api/v1/orders/99901")
        finding.verdict = Verdict.NEEDS_VALIDATION

        res = BountyEligibilityGate.evaluate(finding, scope=self.scope_in)

        self.assertFalse(res.is_eligible)
        self.assertEqual(
            res.status, BountyEligibilityStatus.REJECTED_NOT_CONFIRMED
        )


if __name__ == "__main__":
    unittest.main()
