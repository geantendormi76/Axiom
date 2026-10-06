# -*- coding: utf-8 -*-
"""
Axiom Phase 4 轨道 A: 本地确定性全链路 E2E 物理基准测试 (Track A MVP)
基于真实 LocalFixtureServer 物理端口，端到端打通不可逆因果 12 步全真值链:
Skill -> CapabilityGate -> Graph -> Planner -> Verifier -> Candidate -> IndependentVerifier -> PromotionGate -> BountyGate -> Projector
"""
import tempfile
import unittest
from pathlib import Path

from fixtures.local_server_fixture import LocalFixtureServer
from axiom.ast.models import EndpointIR
from axiom.brain.hypothesis import SecurityInvariant
from axiom.brain.scope import ResearchScope
from axiom.findings.models import (
    FindingRecord,
    Remediation,
    Severity,
    TraceStep,
    Verdict,
)
from axiom.gates.bounty_eligibility import (
    BountyEligibilityGate,
    BountyEligibilityStatus,
)
from axiom.gates.verification import (
    IndependentVerifier,
    PromotionGate,
)
from axiom.graph.engine import ResearchGraph
from axiom.graph.models import HypothesisMemoryState, ObservationRef
from axiom.planner.contracts import ExperimentCandidate
from axiom.planner.engine import InformationGainPlanner
from axiom.reporting.models import (
    CoverageLedger,
    CoverageStatus,
    CoverageUnit,
    ResearchRun,
    RunStatus,
)
from axiom.reporting.projector import ReportProjector
from axiom.skills.registry import SkillRegistry
from axiom.tools.contracts import HttpSendSpec
from axiom.verifier.fresh_verifier import (
    FreshSandboxVerifier,
    PoCSpecification,
    PoCType,
)

REPO_ROOT = Path(__file__).resolve().parents[2]


class BenchmarkTrackAE2ETests(unittest.TestCase):
    def test_01_complete_bounty_lifecycle_on_physical_fixture(self) -> None:
        """【轨道 A 核心验收】在物理测试桩上无 Mock 跑通 12 步因果全真值链"""
        with LocalFixtureServer() as fixture:
            scope = ResearchScope(
                target_domain="127.0.0.1",
                allowed_methods=["GET", "POST"],
            )
            endpoint = EndpointIR(
                method="GET",
                path="/ok",
                endpoint_id="GET:/ok",
                extracted_params=["order_id"],
            )
            auth_invariant = SecurityInvariant(
                invariant_type="auth_boundary",
                statement="Protected API route must enforce authentication token verification",
            )

            # -------------------------------------------------------------
            # 步骤 1: 技能发现与动态匹配 (Skills System)
            # -------------------------------------------------------------
            skills_dir = REPO_ROOT / ".agents" / "skills"
            skill_reg = SkillRegistry.load_from_directory(skills_dir)
            matched_skills = skill_reg.match_skills({"object_identifier", "tenant_context"})
            self.assertGreaterEqual(len(matched_skills), 1)
            active_skill = matched_skills[0]
            self.assertEqual(active_skill.skill_id, "api-authorization-bola")

            # -------------------------------------------------------------
            # 步骤 2: 状态图谱初始化 (ResearchGraph Projection)
            # -------------------------------------------------------------
            graph = ResearchGraph(run_id="RUN-BENCHMARK-TRACK-A")
            hyp_id = "H-BOLA-LOCAL-01"
            graph.project_endpoint(endpoint.endpoint_id, endpoint.method, endpoint.path, "asset:127.0.0.1")
            graph.project_hypothesis(hyp_id, endpoint.endpoint_id, "authorization", HypothesisMemoryState.PROPOSED)

            # -------------------------------------------------------------
            # 步骤 3: 信息增益科学规划 (Information Gain Planning)
            # -------------------------------------------------------------
            target_url = f"{fixture.base_url}/ok"
            candidate = ExperimentCandidate(
                candidate_id="exp-cand-01",
                endpoint_id=endpoint.endpoint_id,
                hypothesis_id=hyp_id,
                principal_id="principal_attacker_beta",
                skill_name=active_skill.skill_id,
                send_spec=HttpSendSpec(method="GET", url=target_url),
            )

            planner = InformationGainPlanner(graph=graph, scope=scope)
            plans = planner.plan([candidate], max_budget=1)
            self.assertEqual(len(plans), 1)
            best_plan = plans[0]
            self.assertEqual(best_plan.selection_rank, 1)
            self.assertGreater(best_plan.score.net_utility, 0.0)

            # -------------------------------------------------------------
            # 步骤 4: 双盲纯净隔离复验 (Fresh Independent Verification)
            # -------------------------------------------------------------
            poc = PoCSpecification(
                poc_type=PoCType.CURL,
                method=best_plan.candidate.send_spec.method,
                target_url=best_plan.candidate.send_spec.url,
                expected_status_code=200,
                expected_markers=["fixture_ready"],
                reproducible_curl=f"curl -s -i '{target_url}'",
            )

            verifier = FreshSandboxVerifier(verifier_id="track-a-fresh-verifier", scope=scope)
            verification_result = verifier.verify_poc(
                poc=poc,
                invariant=auth_invariant,
                endpoint=endpoint,
            )

            # 断言物理网络实际击穿 (收到 200 且无鉴权凭据 -> vulnerable)
            self.assertTrue(verification_result.is_reproduced)
            self.assertEqual(verification_result.status_code, 200)
            self.assertEqual(verification_result.invariant_evaluation.status, "vulnerable")

            # -------------------------------------------------------------
            # 步骤 5: 更新状态图谱记忆 (Graph Memory Update)
            # -------------------------------------------------------------
            obs_ref = ObservationRef(
                evidence_id="ev:benchmark:track-a:001",
                content_hash=verification_result.content_hash,
                status_code=verification_result.status_code,
                observed_at="2026-10-05T00:00:00Z",
                principal_id="principal_attacker_beta",
            )
            graph.project_observation(
                endpoint_id=endpoint.endpoint_id,
                obs_ref=obs_ref,
                verifies_hypothesis=hyp_id,
            )
            self.assertEqual(graph.get_hypothesis_state(hyp_id), HypothesisMemoryState.VERIFIED)

            # -------------------------------------------------------------
            # 步骤 6: 技术确权与赏金资格两权分立门禁 (Gates Tier)
            # -------------------------------------------------------------
            # 6.1 初创态候选发现实体 (NEEDS_VALIDATION, severity=None)
            finding_candidate = FindingRecord(
                finding_id="FINDING-TRACK-A-BOLA",
                verdict=Verdict.NEEDS_VALIDATION,
                fingerprint="fp:authorization:local_orders:track_a_001",
                title="BOLA: 本地服务受保护端点无凭证物理放行",
                description="物理请求在未携带合法凭证状态下成功获取敏感回显",
                root_cause=None,
                severity=None,
                poc_code=poc.reproducible_curl,
                endpoint_refs=[endpoint.endpoint_id],
                evidence_refs=["ev:benchmark:track-a:001"],
                remediation=Remediation(summary="增加中间件鉴权", guidance="校验 Authorization 标头与属主"),
                trace=[TraceStep(step_type="sink", file_path="server.py", line=10, scope="handle", description="放行点")],
                unresolved_blocker="Pending independent verification",
            )

            # 6.2 独立复核法官签署因果事实 (originator 与 verifier 身份严格分立)
            independent_verifier = IndependentVerifier(verifier_id="track-a-independent-judge")
            v_sign = independent_verifier.verify(
                finding=finding_candidate,
                originator_id="track-a-hunter-agent",
            )
            self.assertEqual(v_sign.verdict.value, "VERIFIED")

            # 6.3 单一晋级边：全局唯一合法产生 Verdict.CONFIRMED 的跃迁入口
            finding = PromotionGate.promote(
                finding=finding_candidate,
                verification_result=v_sign,
                severity=Severity.HIGH,
                root_cause="端点未对调用方执行鉴权与租户属主核验",
            )
            self.assertEqual(finding.verdict, Verdict.CONFIRMED)
            self.assertEqual(finding.severity, Severity.HIGH)

            # 6.4 赏金商业资格审查门禁 (两权分立)
            eligibility_result = BountyEligibilityGate.evaluate(
                finding=finding,
                scope=scope,
                known_fingerprints=set(),
            )

            # 核心断言: 全链路 100% 达标，取得赏金提交资格 (ELIGIBLE)
            self.assertTrue(eligibility_result.is_eligible)
            self.assertEqual(eligibility_result.status, BountyEligibilityStatus.ELIGIBLE)
            self.assertTrue(eligibility_result.checklist.all_passed())

            # -------------------------------------------------------------
            # 步骤 7: 战报只读投影原子落盘 (Reporting Tier)
            # -------------------------------------------------------------
            run = ResearchRun(
                run_id="RUN-BENCHMARK-TRACK-A",
                target_root="127.0.0.1",
                scope=scope,
                status=RunStatus.COMPLETED,
            )
            ledger = CoverageLedger(run_id="RUN-BENCHMARK-TRACK-A")
            ledger.add_unit(CoverageUnit(
                coverage_id="api-local-authorization",
                surface="api",
                boundary="tenant_isolation",
                subsystem="orders",
                attack_class="authorization",
                starting_paths=["/ok"],
                status=CoverageStatus.COVERED,
                reviewed_paths=["/ok"],
                check_refs=["CHK-LOCAL-01"],
            ))

            projector = ReportProjector(run=run, ledger=ledger, findings=[finding])
            with tempfile.TemporaryDirectory() as tmpdir:
                deliverables = projector.project_all(tmpdir)
                self.assertEqual(len(deliverables), 8)
                self.assertTrue(deliverables["bounty_submission_md"].exists())
                self.assertTrue(deliverables["sarif_json"].exists())
                self.assertTrue(deliverables["openvex_json"].exists())
                bounty_md = deliverables["bounty_submission_md"].read_text(encoding="utf-8")
                self.assertIn("Bug Bounty Vulnerability Submission", bounty_md)
                self.assertIn(poc.reproducible_curl, bounty_md)


if __name__ == "__main__":
    unittest.main()
