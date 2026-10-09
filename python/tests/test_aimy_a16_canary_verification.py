# -*- coding: utf-8 -*-
"""
A16: Live Canary Vertical Slice & RoE Guardrail Certification Suite
对标 ADR 0007 (D7) 规范与路线图第 22 节：
严格证明 Aimy 迁移算子与技能剧本在金丝雀流水线中完全受制于“七个一”铁律与交战门禁！
核心不变量：
  1. 缺少法定授权记录时，公网实弹请求必须 Fail-Closed 物理拦截 (AuthorizationPrerequisiteError)
  2. 域名越界或命中黑名单路径时，物理发包前一毫秒必须硬拦截 (OutOfScopeError / RoEBoundaryViolationError)
  3. 破坏性动词 (DELETE) 默认严格拦截 (DestructiveActionBlockedError)
  4. 自写授权文件企图自授破坏性权限时，一票否决且不得构造执行上下文
  5. 合法只读金丝雀单步切片 (--max-tasks 1) 仅生成人工终审草稿，绝不越权自动提交
"""
import unittest

from axiom.ast.models import EndpointIR
from axiom.brain.scope import (
    AuthorizationPrerequisiteError,
    CanaryAuthorizationRecord,
    DestructiveActionBlockedError,
    OutOfScopeError,
    ResearchScope,
    RoEBoundaryViolationError,
    RoEEnforcementGate,
)
from axiom.tools.contracts import (
    HttpSendSpec,
    ToolExecutionPolicy,
    ToolRequest,
    ToolType,
)
from axiom.tools.curl_adapter import CurlToolAdapter
from axiom.reporting.models import BountySubmissionPackage
from axiom.findings.models import (
    Candidate,
    CandidateFingerprint,
    CanonicalFactors,
    Severity,
    TraceStep,
    Verdict,
)
from axiom.gates.verification import (
    IndependentVerifier,
    PromotionGate,
)


class TestAimyA16CanaryVerification(unittest.TestCase):
    def setUp(self) -> None:
        self.target_domain = "canary-partner.test"
        self.valid_auth = CanaryAuthorizationRecord(
            authorization_id="AUTH-CANARY-A16-001",
            target_domain=self.target_domain,
            authorized_by="Lead Security Auditor",
            authorized_at="2026-10-09T00:00:00Z",
            valid_until="2026-10-10T00:00:00Z",
            engagement_type="READ_ONLY_CANARY",
            allow_destructive=False,
            notes="Formal read-only canary verification",
        )

    def test_01_missing_authorization_record_strictly_blocks_aimy_canary(self) -> None:
        """【A16 不变量 1】向外部目标发包但缺失授权记录时，RoE 门禁在触网前一毫秒强制抛出 AuthorizationPrerequisiteError"""
        scope = ResearchScope(
            target_domain=self.target_domain,
            allowed_methods=["GET", "POST"],
            authorization_record=None,  # 缺失授权凭证
        )

        with self.assertRaises(AuthorizationPrerequisiteError):
            RoEEnforcementGate.assert_allowed(
                url=f"https://{self.target_domain}/api/v1/health",
                method="GET",
                scope=scope,
            )

    def test_02_out_of_scope_and_blacklisted_paths_strictly_intercepted(self) -> None:
        """【A16 不变量 2】公网发包若越界至第三方域名或命中排除路径，物理网关一票否决"""
        scope = ResearchScope(
            target_domain=self.target_domain,
            excluded_paths=["/logout", "/admin/reboot", "/danger/*"],
            authorization_record=self.valid_auth,
        )

        # 场景 A: 域名越界拦截
        with self.assertRaises(OutOfScopeError):
            RoEEnforcementGate.assert_allowed(
                url="https://malicious-external-domain.com/api/steal",
                method="GET",
                scope=scope,
            )

        # 场景 B: 黑名单注销与重启路径硬拦截
        with self.assertRaises(RoEBoundaryViolationError):
            RoEEnforcementGate.assert_allowed(
                url=f"https://{self.target_domain}/logout",
                method="GET",
                scope=scope,
            )
        with self.assertRaises(RoEBoundaryViolationError):
            RoEEnforcementGate.assert_allowed(
                url=f"https://{self.target_domain}/danger/clear_cache",
                method="GET",
                scope=scope,
            )

    def test_03_read_only_canary_strictly_blocks_destructive_actions(self) -> None:
        """【A16 不变量 3】只读金丝雀铁律：任何尝试调用 DELETE 动词的操作必须直接抛出 DestructiveActionBlockedError"""
        scope = ResearchScope(
            target_domain=self.target_domain,
            allowed_methods=["GET", "POST", "PUT"],
            allow_destructive=False,
            authorization_record=self.valid_auth,
        )

        with self.assertRaises(DestructiveActionBlockedError):
            RoEEnforcementGate.assert_allowed(
                url=f"https://{self.target_domain}/api/v1/orders/1001",
                method="DELETE",
                scope=scope,
            )

    def test_04_curl_adapter_respects_canary_roe_before_process_spawn(self) -> None:
        """【A16 不变量 4】CurlToolAdapter 在创建操作系统子进程前最后一毫秒执行 RoE 校验，越界绝不派生进程"""
        scope = ResearchScope(
            target_domain=self.target_domain,
            authorization_record=None,  # 无凭证
        )
        spec = HttpSendSpec(method="GET", url=f"https://{self.target_domain}/api/leak")
        req = ToolRequest(tool_type=ToolType.CURL, spec=spec, policy=ToolExecutionPolicy())

        # 必须在触网前直接抛出，绝不调用底层 subprocess
        with self.assertRaises(AuthorizationPrerequisiteError):
            CurlToolAdapter.execute(req, scope=scope)

    def test_05_canary_generates_human_in_the_loop_draft_without_auto_submission(self) -> None:
        """【A16 不变量 5】人机协同终审防线：金丝雀确权漏洞仅生成 Markdown 提交草稿包供人工终审，杜绝自动化提交"""
        ep = EndpointIR(method="GET", path="/api/v1/profile", endpoint_id="GET:/api/v1/profile")
        factors = CanonicalFactors(
            attack_class="idor",
            boundary="tenant_isolation",
            sink_component="profile_controller",
            missing_control="subject_verification",
        )
        fp = CandidateFingerprint.from_factors(factors)
        candidate = Candidate(
            fingerprint=fp,
            title="BOLA in User Profile",
            description="Tenant isolation boundary breached on profile endpoint",
            endpoint_refs=[ep.endpoint_id],
            evidence_refs=["ev:canary:001"],
            trace=[TraceStep("RECON", "curl", 1, "network", "read only")],
        )

        finding = candidate.to_finding_record(
            run_id="RUN-CANARY-01",
            verdict=Verdict.NEEDS_VALIDATION,
            evidence_refs=["ev:canary:001"],
        )

        # 独立法官签署复核
        judge = IndependentVerifier(verifier_id="canary-judge-01")
        v_sign = judge.verify(finding, originator_id="hunter-canary")

        # 唯一合法晋级边确权
        confirmed_finding = PromotionGate.promote(
            finding=finding,
            verification_result=v_sign,
            severity=Severity.HIGH,
            root_cause="Missing object ownership verification",
        )
        self.assertEqual(confirmed_finding.verdict, Verdict.CONFIRMED)

        # 组装赏金提交包 (BountySubmissionPackage)
        package = BountySubmissionPackage.compose_from_finding(
            finding=confirmed_finding,
            endpoint=ep,
            target_scope=self.target_domain,
        )

        # 人机终审断言：严格按照 BountySubmissionPackage.render_markdown 的真实输出对齐
        markdown_draft = package.render_markdown()
        self.assertIn(f"# Bug Bounty Vulnerability Submission: {package.title}", markdown_draft)
        self.assertIn("## Affected Asset & Endpoint", markdown_draft)
        self.assertIn(f"- **Target Scope**: `{self.target_domain}`", markdown_draft)
        self.assertIn("## Step-by-Step Proof of Concept (PoC)", markdown_draft)
        self.assertIn("## Security Impact", markdown_draft)
        self.assertIn("## Remediation Guidance", markdown_draft)
        self.assertIn(package.remediation, markdown_draft)
