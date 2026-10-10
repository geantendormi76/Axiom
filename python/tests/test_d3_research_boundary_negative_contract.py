# -*- coding: utf-8 -*-
"""
Phase 2: D3 研究引擎与图谱因果边界深度加固 (Research Engine & Boundary Hardening) 架构负向测试
严格遵循 RED Phase 规范：证明当前代码存在图谱物证伪造放行与死循环假说未剔除缺陷。
"""

import unittest

from axiom.brain.scope import (
    CanaryAuthorizationRecord,
    ResearchScope,
    RoEEnforcementGate,  # noqa: F401 (保留导入以对齐 RoE 前置门禁符号，测试内未直接调用)
)
from axiom.ast.models import EndpointIR
from axiom.graph.models import (
    ObservationRef,
)
from axiom.graph.engine import ResearchGraph
from axiom.planner.contracts import ExperimentCandidate
from axiom.planner.engine import InformationGainPlanner
from axiom.tools.contracts import HttpSendSpec
from axiom.brain.loop_types import AbortSignal, ResearchEventType
from axiom.brain.research_loop import (
    ResearchLoopConfig,
    ResearchLoopContext,
    run_research_loop,
)
from axiom.oracle.denial import DenialObservation, DenialClassificationResult, DenialHypothesis, DenialLayer, DenialCategory, EvidenceGrade
from axiom.evidence.chain import EvidenceVerdict
from axiom.tools.transport import HttpTransport


class D3ResearchBoundaryNegativeContractTests(unittest.TestCase):
    """D3 认知引擎、图谱因果与死循环阻断负向契约测试"""

    def setUp(self) -> None:
        self.graph = ResearchGraph(run_id="RUN-PHASE2-RED")
        auth_record = CanaryAuthorizationRecord(
            authorization_id="AUTH-TEST-FIXTURE",
            target_domain="target.local",
            authorized_by="test-fixture",
            # 窗口已更新为当前 UTC 时间下有效、宽裕且确定的区间；断言未改动。
            authorized_at="2026-10-01T00:00:00Z",
            valid_until="2027-10-01T00:00:00Z",
        )
        self.scope = ResearchScope(target_domain="target.local", authorization_record=auth_record)
        self.endpoint_id = "GET:/api/v1/users"
        self.graph.project_endpoint(self.endpoint_id, "GET", "/api/v1/users")
        self.hyp_id = "H-AUTH-TEST"
        self.graph.project_hypothesis(self.hyp_id, self.endpoint_id, "authorization")

    def test_01_graph_projection_purity_strictly_rejects_empty_hash_or_id(self) -> None:
        """【D3-1 铁律】图谱严禁伪造物证：empty evidence_id 或 empty content_hash 必须抛出 ValueError 阻断"""
        # 场景 A: 伪造物证，content_hash 为空
        obs_empty_hash = ObservationRef(
            evidence_id="ev-bogus-001",
            content_hash="",  # 违背物理真实性
            status_code=403,
            observed_at="2026-10-06T00:00:00Z",
        )

        with self.assertRaises(ValueError, msg="RED: ResearchGraph 允许空 content_hash 节点，违背物理证据唯真律"):
            self.graph.project_observation(
                endpoint_id=self.endpoint_id,
                obs_ref=obs_empty_hash,
            )

        # 场景 B: 伪造物证，evidence_id 为空
        obs_empty_id = ObservationRef(
            evidence_id="",  # 缺失物理出处
            content_hash="e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            status_code=403,
            observed_at="2026-10-06T00:00:00Z",
        )

        with self.assertRaises(ValueError, msg="RED: ResearchGraph 允许空 evidence_id 节点，违背血统溯源律"):
            self.graph.project_observation(
                endpoint_id=self.endpoint_id,
                obs_ref=obs_empty_id,
            )

    def test_02_planner_must_strictly_exclude_candidates_with_zero_gain(self) -> None:
        """【D3-2 铁律】死循环绝对阻断：针对已被证伪/实锤假说的实验，plan() 必须彻底将其剔除出执行计划"""
        # 1. 在图谱中确凿证伪该假说
        obs_valid = ObservationRef(
            evidence_id="ev-valid-403",
            content_hash="e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            status_code=403,
            observed_at="2026-10-06T00:00:00Z",
        )
        self.graph.project_observation(
            endpoint_id=self.endpoint_id,
            obs_ref=obs_valid,
            refutes_hypothesis=self.hyp_id,
        )
        self.assertTrue(self.graph.is_hypothesis_refuted(self.hyp_id))

        # 2. 构造针对该已证伪假说的候选实验
        candidate_dead = ExperimentCandidate(
            candidate_id="cand-dead-loop-01",
            endpoint_id=self.endpoint_id,
            hypothesis_id=self.hyp_id,
            principal_id="attacker-bob",
            skill_name="api-auth",
            send_spec=HttpSendSpec(method="GET", url="https://target.local/api/v1/users"),
        )

        # 构造一个全新假说候选 (合规有益)
        hyp_live = "H-AUTH-LIVE"
        self.graph.project_hypothesis(hyp_live, self.endpoint_id, "authorization")
        candidate_live = ExperimentCandidate(
            candidate_id="cand-live-02",
            endpoint_id=self.endpoint_id,
            hypothesis_id=hyp_live,
            principal_id="attacker-bob",
            skill_name="api-auth",
            send_spec=HttpSendSpec(method="GET", url="https://target.local/api/v1/users"),
        )

        planner = InformationGainPlanner(graph=self.graph, scope=self.scope)
        planned = planner.plan([candidate_dead, candidate_live], max_budget=10)

        # 核心断言：死循环候选 (gain=0.0 / utility < 0) 必须被一票否决彻底排除，绝不可进入最终计划
        planned_cand_ids = [p.candidate.candidate_id for p in planned]
        self.assertNotIn(
            "cand-dead-loop-01",
            planned_cand_ids,
            "RED: plan() 依然批准了已被证伪假说的候选实验，未能从计划层阻断死循环发包",
        )
        self.assertEqual(len(planned), 1)
        self.assertEqual(planned[0].candidate.candidate_id, "cand-live-02")

    def test_03_research_loop_strictly_enforces_zero_turn_bound(self) -> None:
        """【D3-3 铁律】确定性步数截断：max_turns=0 时主循环严格零步零发包退出"""
        endpoint = EndpointIR(method="GET", path="/api/test", endpoint_id="GET:/api/test")
        baseline_obs = DenialObservation(status_code=403, body_preview="Forbidden")
        classification = DenialClassificationResult(
            primary_hypothesis=DenialHypothesis(
                hypothesis_id="H-INIT",
                layer=DenialLayer.AUTHORIZATION,
                category=DenialCategory.ACCESS_POLICY_DENIAL,
                confidence=1.0,
                evidence_grade=EvidenceGrade.GRADE_A,
            )
        )
        context = ResearchLoopContext(
            endpoint=endpoint,
            target_url="https://target.local/api/test",
            baseline_observation=baseline_obs,
            denial_classification=classification,
        )
        config = ResearchLoopConfig(max_turns=0, max_budget=0)

        # 采用 Dummy 传输层
        class FailIfCalledTransport(HttpTransport):
            def request(self, *args, **kwargs):
                raise AssertionError("当 max_turns=0 时严禁调用任何实际网络发包！")

        res = run_research_loop(context=context, config=config, transport=FailIfCalledTransport())
        self.assertEqual(res.turns_executed, 0, "max_turns=0 时执行轮数必须恒为 0")
        self.assertEqual(res.probes_dispatched, 0, "max_turns=0 时物理发包数必须恒为 0")
        self.assertFalse(res.breakthrough_achieved)

    def test_04_external_abort_signal_halts_deterministically_before_turn_one(self) -> None:
        """【D3-4 铁律】外部取消触发权：循环启动前已中止的信号，主循环必须立即收敛为 INCONCLUSIVE"""
        endpoint = EndpointIR(method="GET", path="/api/test", endpoint_id="GET:/api/test")
        baseline_obs = DenialObservation(status_code=403, body_preview="Forbidden")
        classification = DenialClassificationResult(
            primary_hypothesis=DenialHypothesis(
                hypothesis_id="H-INIT",
                layer=DenialLayer.AUTHORIZATION,
                category=DenialCategory.ACCESS_POLICY_DENIAL,
                confidence=1.0,
                evidence_grade=EvidenceGrade.GRADE_A,
            )
        )
        context = ResearchLoopContext(
            endpoint=endpoint,
            target_url="https://target.local/api/test",
            baseline_observation=baseline_obs,
            denial_classification=classification,
        )
        config = ResearchLoopConfig(max_turns=5, max_budget=5)

        signal = AbortSignal()
        signal.abort(reason="Supervisor emergency kill switch")

        class FailIfCalledTransport(HttpTransport):
            def request(self, *args, **kwargs):
                raise AssertionError("已中止的循环严禁物理出网！")

        events = []
        res = run_research_loop(
            context=context,
            config=config,
            transport=FailIfCalledTransport(),
            emit=lambda e: events.append(e),
            signal=signal,
        )

        self.assertTrue(res.aborted)
        self.assertEqual(res.abort_reason, "Supervisor emergency kill switch")
        self.assertEqual(res.final_verdict, EvidenceVerdict.INCONCLUSIVE)
        self.assertEqual(res.turns_executed, 0)
        self.assertEqual(res.probes_dispatched, 0)
        self.assertIn(ResearchEventType.ABORTED, [e.event_type for e in events])
