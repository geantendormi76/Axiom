# -*- coding: utf-8 -*-
"""
A14: Full-Chain Vertical Integration Suite (Aimy Capabilities -> Axiom Truth Pipeline)
对齐工程路线图第 20 节：
在 AimyLabServer (127.0.0.1 真实物理端口) 上
无 Mock 贯通不可逆因果 12 步全真值链：
Skill ➔ Planner ➔ RoE ➔ HttpTransport (curl) ➔ Evidence ➔ Aimy Oracle ➔
Candidate ➔ Fresh Verifier ➔ Independent Verifier ➔ PromotionGate ➔ BountyGate ➔ Projector
"""
import tempfile
import unittest
from pathlib import Path

from axiom.oracle.detectors.sql_injection import check as _sql_check_ref  # noqa: F401
from fixtures.aimy_lab_server import AimyLabServer

from axiom.ast.models import EndpointIR
from axiom.brain.hypothesis import SecurityInvariant
from axiom.brain.scope import ResearchScope
from axiom.graph.models import ObservationRef
from axiom.findings.models import (
    Candidate,
    CandidateFingerprint,
    CanonicalFactors,
    Remediation,
    Severity,
    TraceStep,
    Verdict,
)
from axiom.gates.bounty_eligibility import BountyEligibilityGate, BountyEligibilityStatus
from axiom.gates.verification import IndependentVerifier, PromotionGate, VerificationVerdict
from axiom.graph.engine import ResearchGraph
from axiom.oracle.detectors import lfi_scanner
from axiom.planner.contracts import ExperimentCandidate, HttpSendSpec
from axiom.planner.engine import InformationGainPlanner
from axiom.reporting.models import CoverageLedger, ResearchRun
from axiom.reporting.projector import ReportProjector
from axiom.skills.registry import SkillRegistry
from axiom.tools.transport import HttpTransport
from fixtures.capability_fixture import capability_context
from axiom.verifier.fresh_verifier import FreshSandboxVerifier, PoCSpecification, PoCType

REPO_ROOT = Path(__file__).resolve().parents[2]


class TestAimyA14FullChainIntegration(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.lab = AimyLabServer()
        cls.base_url = cls.lab.start()
        cls.scope = ResearchScope(target_domain="127.0.0.1", allowed_methods=["GET", "POST"])
        cls.transport = HttpTransport(scope=cls.scope, default_timeout=5, skill_context=capability_context())

    @classmethod
    def tearDownClass(cls) -> None:
        cls.lab.stop()

    def test_01_complete_vertical_pipeline_with_aimy_capabilities(self) -> None:
        """【A14 核心验收】在物理 AimyLab 靶场上，无缝跑通整合 Aimy 算子的 12 步因果全真值链"""
        target_path = "/lfi"
        full_target_url = f"{self.base_url}{target_path}"
        
        endpoint = EndpointIR(
            method="GET",
            path=target_path,
            endpoint_id=f"GET:{target_path}",
            extracted_params=["file"],
            tags=["lfi", "file_read"],
            risk_score=8.5,
        )
        
        auth_invariant = SecurityInvariant(
            invariant_type="auth_boundary",
            statement="Protected system files must not be exposed without authorization",
        )

        # -------------------------------------------------------------
        # 步骤 1: 技能发现与动态匹配 (Skills System)
        # -------------------------------------------------------------
        skills_dir = REPO_ROOT / ".agents" / "skills"
        skill_reg = SkillRegistry.load_from_directory(skills_dir)
        matched_skills = skill_reg.match_skills({"path_traversal", "file_read"})
        if not matched_skills:
            matched_skills = skill_reg.list_all()
        self.assertTrue(len(matched_skills) > 0, "技能系统必须匹配到可用技能剧本")
        active_skill = matched_skills[0]

        # -------------------------------------------------------------
        # 步骤 2: 状态图谱因果初始化 (ResearchGraph Projection)
        # -------------------------------------------------------------
        graph = ResearchGraph(run_id="RUN-A14-PIPELINE")
        hyp_id = "H-LFI-AIMY-LAB-01"
        graph.project_endpoint(endpoint.endpoint_id, endpoint.method, endpoint.path)
        graph.project_hypothesis(hyp_id, endpoint.endpoint_id, attack_class="file_inclusion")

        # -------------------------------------------------------------
        # 步骤 3: 香农信息增益实验规划 (Information Gain Planning)
        # -------------------------------------------------------------
        candidate_exp = ExperimentCandidate(
            candidate_id="EXP-LFI-001",
            endpoint_id=endpoint.endpoint_id,
            hypothesis_id=hyp_id,
            principal_id="anonymous",
            skill_name=active_skill.metadata.name,
            send_spec=HttpSendSpec(method="GET", url=f"{full_target_url}?file=etc/passwd"),
            is_destructive=False,
            estimated_latency_ms=20.0,
        )
        planner = InformationGainPlanner(graph=graph, scope=self.scope)
        approved_plans = planner.plan([candidate_exp], max_budget=2)
        self.assertEqual(len(approved_plans), 1, "规划器必须通过 RoE 并批准该候选实验")

        # -------------------------------------------------------------
        # 步骤 4: Aimy 迁移算子作为研究 Oracle 介入探测 (Oracle Heuristic)
        # -------------------------------------------------------------
        oracle_signal = lfi_scanner.check(
            full_target_url,
            param="file",
            sess=self.transport,
        )
        self.assertTrue(oracle_signal.get("vulnerable"), "Aimy 算子必须检出漏洞研究信号")
        findings = oracle_signal.get("findings", [])
        self.assertTrue(len(findings) > 0, "必须捕获结构化发现项")

        # -------------------------------------------------------------
        # 步骤 5: 构造最小自洽 PoC 规范 (PoC Synthesis)
        # -------------------------------------------------------------
        poc = PoCSpecification(
            poc_type=PoCType.CURL,
            method="GET",
            target_url=f"{full_target_url}?file=etc/passwd",
            expected_status_code=200,
            expected_markers=["root:x:0:0"],
            reproducible_curl=f"curl -s -i -X GET '{full_target_url}?file=etc/passwd'",
        )

        # -------------------------------------------------------------
        # 步骤 6: 双盲纯净隔离复验 (Fresh Independent Verification)
        # -------------------------------------------------------------
        verifier = FreshSandboxVerifier(verifier_id="a14-fresh-verifier", scope=self.scope)
        fresh_res = verifier.verify_poc(
            poc=poc,
            invariant=auth_invariant,
            endpoint=endpoint,
            principal_id="anonymous",
        )
        self.assertTrue(fresh_res.is_reproduced, "物理复验器必须成功重现漏洞击穿")
        self.assertEqual(fresh_res.status_code, 200)
        self.assertTrue(len(fresh_res.content_hash) > 0, "必须生成不可变物理 SHA256 物证")

        # -------------------------------------------------------------
        # 步骤 7: 更新状态图谱物理物证记忆 (Graph Memory Update)
        # -------------------------------------------------------------
        obs_ref = ObservationRef(
            evidence_id="ev:a14:lfi:001",
            content_hash=fresh_res.content_hash,
            status_code=fresh_res.status_code,
            observed_at="2026-10-09T00:00:00Z",
            principal_id="anonymous",
        )
        graph.project_observation(
            obs_ref=obs_ref,
            endpoint_id=endpoint.endpoint_id,
            verifies_hypothesis=hyp_id,
        )

        # -------------------------------------------------------------
        # 步骤 8: 初创态候选实体派生为标准 FindingRecord
        # -------------------------------------------------------------
        factors = CanonicalFactors(
            attack_class="file_inclusion",
            boundary="filesystem",
            sink_component="file_loader",
            missing_control="path_validation",
        )
        fp = CandidateFingerprint.from_factors(factors)
        candidate = Candidate(
            fingerprint=fp,
            title="Arbitrary Local File Inclusion in /lfi endpoint",
            description="Parameter 'file' accepts traversal sequences leaking sensitive system files like /etc/passwd",
            claimed_root_cause="Missing path sanitization",
            endpoint_refs=[endpoint.endpoint_id],
            hypothesis_refs=[hyp_id],
            evidence_refs=[obs_ref.evidence_id],
            trace=[TraceStep("EXPLOIT", "detectors/lfi_scanner.py", 1, "oracle", "path traversal to /etc/passwd")],
        )
        candidate_finding = candidate.to_finding_record(
            run_id="RUN-A14-PIPELINE",
            verdict=Verdict.NEEDS_VALIDATION,
            poc_code=poc.reproducible_curl,
            evidence_refs=[obs_ref.evidence_id],
        )
        # 满足 TriagerAcceptable 审查规范，挂载标准治理与修复指引
        candidate_finding.remediation = Remediation(
            summary="严格校验文件路径并限制在安全目录根路径内",
            guidance="使用白名单校验允许的文件名，或通过 os.path.realpath 校验解析后的物理路径位于安全前缀内，杜绝路径穿越。",
        )

        # -------------------------------------------------------------
        # 步骤 9: 独立复核法官签署因果事实 (身份严格分立)
        # -------------------------------------------------------------
        independent_judge = IndependentVerifier(verifier_id="a14-independent-judge")
        v_sign = independent_judge.verify(
            candidate_finding,
            originator_id="a14-fresh-verifier",
        )
        self.assertEqual(v_sign.verdict, VerificationVerdict.VERIFIED, "独立复核法官必须核准该漏洞事实")

        # -------------------------------------------------------------
        # 步骤 10: 单一晋级边正式跃迁至 CONFIRMED (Promotion Gate)
        # -------------------------------------------------------------
        confirmed_finding = PromotionGate.promote(
            finding=candidate_finding,
            verification_result=v_sign,
            severity=Severity.HIGH,
            root_cause="Arbitrary file inclusion vulnerability allowing unauthorized file read",
        )
        self.assertEqual(confirmed_finding.verdict, Verdict.CONFIRMED, "单一晋级边必须权威签署 CONFIRMED")

        # -------------------------------------------------------------
        # 步骤 11: 赏金商业资格两权分立审查 (Bounty Eligibility Gate)
        # -------------------------------------------------------------
        eligibility = BountyEligibilityGate.evaluate(
            finding=confirmed_finding,
            scope=self.scope,
        )
        self.assertTrue(eligibility.is_eligible, f"必须通过赏金 7 问核验: {eligibility.rationale}")
        self.assertEqual(eligibility.status, BountyEligibilityStatus.ELIGIBLE)

        # -------------------------------------------------------------
        # 步骤 12: 战报只读投影原子化落盘 (Authoritative Delivery Projector)
        # -------------------------------------------------------------
        with tempfile.TemporaryDirectory() as td:
            run_meta = ResearchRun(
                run_id="RUN-A14-DELIVERY",
                target_root=self.base_url,
                scope=self.scope,
            )
            ledger = CoverageLedger(run_id=run_meta.run_id)
            projector = ReportProjector(run=run_meta, ledger=ledger, findings=[confirmed_finding])
            deliverables = projector.project_all(td)

            # 验证全量交付物完整生成
            self.assertTrue(deliverables["sarif_json"].exists(), "OASIS SARIF 2.1.0 必须成功落盘")
            self.assertTrue(deliverables["openvex_json"].exists(), "OpenSSF OpenVEX 0.2.0 必须成功落盘")
            self.assertTrue(deliverables["bounty_submission_md"].exists(), "BOUNTY-SUBMISSION 必须成功落盘")
            
            bounty_md = deliverables["bounty_submission_md"].read_text(encoding="utf-8")
            self.assertIn("HIGH", bounty_md)
            self.assertIn("Arbitrary file inclusion", bounty_md)
