# -*- coding: utf-8 -*-
"""
Axiom 赏金闭环最后一条有向边契约：
    BountyEligibilityGate.evaluate()  ──is_eligible──►  known_bounty_fps.add(fingerprint)
                                                          │
                                                          ▼
                                              BountySubmissionPackage

本测试固定「资格闸 → 赏金底账 → 提交包」有向边的四条不变量，且仅通过真实实现
（不 mock BountyEligibilityGate、不绕过资格闸）：

  Case 1  is_eligible=False ：fingerprint 不得写入 known_bounty_fps，不得进入提交包
  Case 2  is_eligible=True  ：fingerprint 必须进入 known_bounty_fps，提交包可生成
  Case 3  duplicate finding ：重复指纹不得进入「新的」提交（底账幂等，不重复入账）
  Case 4  CONFIRMED 缺 bounty 必要字段 ：eligibility failure，不产生交付物

有向边忠实复现自生产主链 run_targeted_audit.py:302-303：
    if bounty_res.is_eligible:
        known_bounty_fps.add(task_finding.fingerprint)

本文件不访问公网、不解析 DNS、不建立 socket、不执行真实 curl；
所有主机名/路径仅作字符串；tempfile.TemporaryDirectory 仅作内存临时落盘。
"""

import tempfile
import unittest
from pathlib import Path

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
from axiom.reporting.models import BountySubmissionPackage
from axiom.reporting.projector import EndpointIR


def apply_bounty_edge(finding, scope, known_bounty_fps):
    """忠实复现生产有向边 run_targeted_audit.py:302-303。

    返回 (result, ledger)，其中 ledger 为入账后的 known_bounty_fps。
    """
    result = BountyEligibilityGate.evaluate(
        finding, scope=scope, known_fingerprints=known_bounty_fps
    )
    if result.is_eligible:
        known_bounty_fps.add(finding.fingerprint)
    return result, known_bounty_fps


class BountySubmissionDirectedEdgeContractTests(unittest.TestCase):
    """BountyEligibilityGate → known_bounty_fps → Submission Package 有向边契约。"""

    def setUp(self) -> None:
        # 全白名单 scope：路径不被排除
        self.scope_in = ResearchScope(target_domain="ikuai8.com", excluded_paths=[])
        # 排除 /api/v1/users 前缀：命中即 out-of-scope
        self.scope_out = ResearchScope(
            target_domain="ikuai8.com", excluded_paths=["/api/v1/users"]
        )

    @staticmethod
    def _confirmed_finding(
        path,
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
                    step_type="entrypoint",
                    file_path="routes/orders.js",
                    line=42,
                    scope="exportOrder",
                    description="调用入口",
                )
            ],
        )

    @staticmethod
    def _compose_and_write(finding, scope, tmp: Path) -> Path:
        """真实调用生产 BountySubmissionPackage 生成提交包并落盘，返回文件路径。"""
        ep = EndpointIR(
            method="GET",
            path=finding.endpoint_refs[0].split(":", 1)[1],
            endpoint_id=finding.endpoint_refs[0],
        )
        pkg = BountySubmissionPackage.compose_from_finding(
            finding=finding, endpoint=ep, target_scope=scope
        )
        out = tmp / "BOUNTY-SUBMISSION.md"
        out.write_text(pkg.render_markdown(), encoding="utf-8")
        return out

    # ------------------------------------------------------------------
    # Case 1: is_eligible=False → 不得写入 known_bounty_fps，不得生成提交包
    # ------------------------------------------------------------------
    def test_01_ineligible_finding_not_written_to_ledger(self) -> None:
        """【范围越界】is_eligible=False 时 fingerprint 不得进入 known_bounty_fps。"""
        finding = self._confirmed_finding("/api/v1/users/export")

        result, ledger = apply_bounty_edge(
            finding, self.scope_out, set()
        )

        self.assertFalse(result.is_eligible)
        self.assertEqual(
            result.status, BountyEligibilityStatus.REJECTED_OUT_OF_SCOPE
        )
        self.assertNotIn(
            finding.fingerprint,
            ledger,
            " ineligible finding 不得写入赏金底账",
        )

    # ------------------------------------------------------------------
    # Case 2: is_eligible=True → 必须入账，提交包可生成
    # ------------------------------------------------------------------
    def test_02_eligible_finding_written_to_ledger_and_package_generated(self) -> None:
        """【受理】is_eligible=True 时 fingerprint 必须进入 known_bounty_fps，且提交包可生成。"""
        finding = self._confirmed_finding("/api/v1/orders/99901")

        result, ledger = apply_bounty_edge(
            finding, self.scope_in, set()
        )

        self.assertTrue(result.is_eligible)
        self.assertEqual(result.status, BountyEligibilityStatus.ELIGIBLE)
        self.assertIn(
            finding.fingerprint,
            ledger,
            " eligible finding 必须写入赏金底账",
        )

        # 提交包可生成：真实调用生产 BountySubmissionPackage 落盘到 tempfile
        with tempfile.TemporaryDirectory() as tmpdir:
            pkg_path = self._compose_and_write(
                finding, self.scope_in.target_domain, Path(tmpdir)
            )
            self.assertTrue(pkg_path.exists())
            self.assertGreater(pkg_path.stat().st_size, 0)
            content = pkg_path.read_text(encoding="utf-8")
            self.assertIn("Bug Bounty Vulnerability Submission", content)
            self.assertIn(finding.title, content)

    # ------------------------------------------------------------------
    # Case 3: duplicate finding → 不得进入「新的」提交（底账幂等）
    # ------------------------------------------------------------------
    def test_03_duplicate_finding_not_readded_to_ledger(self) -> None:
        """【重复上报】已知指纹再次评估返回 REJECTED_DUPLICATE，不重复入账。"""
        existing = "fp:authorization:orders_service:abc12345"
        finding = self._confirmed_finding("/api/v1/orders/99901")

        result, ledger = apply_bounty_edge(
            finding, self.scope_in, {existing}
        )

        self.assertFalse(result.is_eligible)
        self.assertEqual(
            result.status, BountyEligibilityStatus.REJECTED_DUPLICATE
        )
        # 底账幂等：仍仅为原有指纹，未因重复上报而膨胀
        self.assertEqual(ledger, {existing})
        self.assertEqual(len(ledger), 1)

    # ------------------------------------------------------------------
    # Case 4: CONFIRMED 缺 bounty 必要字段 → eligibility failure，不产生交付物
    # ------------------------------------------------------------------
    def test_04_confirmed_finding_missing_bounty_fields_not_written(self) -> None:
        """【缺字段】CONFIRMED 但缺 PoC（Q3 未通过）→ eligibility failure，不写入底账。"""
        finding = self._confirmed_finding("/api/v1/orders/99901", poc="")

        result, ledger = apply_bounty_edge(
            finding, self.scope_in, set()
        )

        self.assertFalse(result.is_eligible)
        self.assertEqual(
            result.status, BountyEligibilityStatus.REJECTED_NO_POC
        )
        self.assertNotIn(
            finding.fingerprint,
            ledger,
            " eligibility failure 的 finding 不得写入赏金底账",
        )

    # ------------------------------------------------------------------
    # 有向边有向性：eligible 与 ineligible 在底账归属上严格对立
    # ------------------------------------------------------------------
    def test_05_ledger_membership_exactly_matches_eligibility(self) -> None:
        """【有向性】对同一 finding，ledger 归属恒等于 is_eligible。"""
        eligible = self._confirmed_finding("/api/v1/orders/99901")
        ineligible = self._confirmed_finding("/api/v1/users/export")

        _, ledger_ok = apply_bounty_edge(eligible, self.scope_in, set())
        _, ledger_bad = apply_bounty_edge(ineligible, self.scope_out, set())

        self.assertEqual(
            eligible.fingerprint in ledger_ok,
            True,
        )
        self.assertEqual(
            ineligible.fingerprint in ledger_bad,
            False,
        )


if __name__ == "__main__":
    unittest.main()
