# -*- coding: utf-8 -*-
"""
Axiom Stage 7: 纯函数研究主循环状态机契约测试
验证事件流、语义等价核验、同态重放与证据链装配
"""
from __future__ import annotations

import unittest

from axiom.ast.models import EndpointIR
from axiom.oracle.denial import (
    DenialCategory,
    DenialClassificationResult,
    DenialHypothesis,
    DenialLayer,
    DenialObservation,
    EvidenceGrade,
    FrontendComponent,
)
from axiom.brain.loop_types import ResearchEvent, ResearchEventType
from axiom.brain.research_loop import ResearchLoopConfig, ResearchLoopContext, run_research_loop
from axiom.tools.transport import HttpTransport, TransportResponse


class MockTransport(HttpTransport):
    def request(self, method, url, payload=None, headers=None, timeout=None):
        if headers and any(k.upper() in ["X-REWRITE-URL", "X-ORIGINAL-URL"] for k in headers):
            return TransportResponse(status_code=200, text='{"secret": "data"}', headers={"Content-Type": "application/json"})
        if url.endswith("/"):
            return TransportResponse(status_code=403, text="Forbidden Root", headers={})
        return TransportResponse(status_code=403, text="Forbidden", headers={})


class ResearchLoopContractTests(unittest.TestCase):
    def test_01_pure_loop_dispatches_events_and_achieves_breakthrough(self) -> None:
        """【契约 1】纯函数循环按序抛出事件，实证突破并装配证据链"""
        endpoint = EndpointIR(method="GET", path="/api/admin", endpoint_id="GET:/api/admin")
        baseline_obs = DenialObservation(status_code=403, body_preview="Forbidden")
        classification = DenialClassificationResult(
            primary_hypothesis=DenialHypothesis(
                hypothesis_id="H1",
                layer=DenialLayer.AUTHORIZATION,
                category=DenialCategory.ACCESS_POLICY_DENIAL,
                confidence=1.0,
                evidence_grade=EvidenceGrade.GRADE_A,
            ),
            frontend_component=FrontendComponent.WAF,
        )
        context = ResearchLoopContext(
            endpoint=endpoint,
            target_url="https://target.local/api/admin",
            baseline_observation=baseline_obs,
            denial_classification=classification,
        )
        config = ResearchLoopConfig(max_turns=50, max_budget=50, expected_resource_markers=['secret'])

        events: list[ResearchEvent] = []
        def mock_sink(evt: ResearchEvent) -> None:
            events.append(evt)

        result = run_research_loop(
            context=context,
            config=config,
            transport=MockTransport(),
            emit=mock_sink,
        )

        # 1. 验证突破达成与证据链装配
        self.assertTrue(result.breakthrough_achieved)
        self.assertIsNotNone(result.evidence_chain)
        self.assertEqual(result.evidence_chain.verdict.value, "CANDIDATE")
        self.assertTrue(result.evidence_chain.replay_record.is_stable)

        # 2. 验证推模式事件流序列完整性
        event_types = [e.event_type for e in events]
        self.assertIn(ResearchEventType.LOOP_START, event_types)
        self.assertIn(ResearchEventType.PROBE_DISPATCHED, event_types)
        self.assertIn(ResearchEventType.SEMANTIC_EVALUATED, event_types)
        self.assertIn(ResearchEventType.REPLAY_COMPLETED, event_types)
        self.assertIn(ResearchEventType.LOOP_END, event_types)


if __name__ == "__main__":
    unittest.main()
