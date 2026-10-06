# -*- coding: utf-8 -*-
"""
Axiom Stage 4: 探针尝试 (ProbeAttempt) 到证据记录 (EvidenceRecord) 映射契约测试
对标 Invar test_research_evidence_all 与尝试计数物理不变量
"""
from __future__ import annotations

import unittest

from axiom.ast.models import EndpointIR
from axiom.brain.hypothesis import ProbeAttempt, ResearchCase
from axiom.evidence.mapper import ProbeAttemptEvidenceMapper
from axiom.evidence.models import AuthPrincipal, EvidenceRecord


class ResearchEvidenceAllTests(unittest.TestCase):
    def setUp(self) -> None:
        self.endpoint = EndpointIR(
            method="POST",
            path="/api/v1/orders/cancel",
            endpoint_id="POST:/api/v1/orders/cancel",
        )
        self.principal = AuthPrincipal(
            principal_id="principal_attacker_01",
            role="authenticated_user",
            tenant_id="tenant_beta",
            token="token_attacker_xyz",
            credential_fingerprint="fp:attacker_01",
        )
        self.target_url = "https://api.ikuai8.com/api/v1/orders/cancel"

    def test_01_attempt_maps_to_evidence_record_accurately(self) -> None:
        """【契约 1】单个 ProbeAttempt 精确单射为符合规范的 EvidenceRecord 事实"""
        attempt = ProbeAttempt(
            attempt_number=1,
            payload={"order_id": 999},
            status_code=403,
            response_preview='{"code": 403, "msg": "forbidden"}',
            interpretation="ACCESS_POLICY_DENIAL",
            mutation_reason="initial_probe",
        )

        ev = ProbeAttemptEvidenceMapper.to_evidence(
            endpoint=self.endpoint,
            attempt=attempt,
            target_url=self.target_url,
            run_id="RUN-MAPPER-001",
            task_id="TASK-MAPPER-001",
            principal=self.principal,
        )

        self.assertIsInstance(ev, EvidenceRecord)
        self.assertEqual(ev.run_id, "RUN-MAPPER-001")
        self.assertEqual(ev.task_id, "TASK-MAPPER-001")
        self.assertEqual(ev.attempt_id, 1)
        self.assertEqual(ev.request.method, "POST")
        self.assertEqual(ev.request.url, self.target_url)
        self.assertEqual(ev.request.headers.get("Authorization"), "Bearer token_attacker_xyz")
        self.assertEqual(ev.response.status_code, 403)
        self.assertEqual(ev.response.body_preview, '{"code": 403, "msg": "forbidden"}')
        self.assertTrue(ev.evidence_id.startswith("ev:RUN-MAPPER-001:1:"))
        self.assertEqual(len(ev.content_hash), 64)

    def test_02_case_attempts_sequence_maps_to_evidence_history(self) -> None:
        """【契约 2】ResearchCase 中积累的全部 attempts 映射为有序证据历史"""
        case = ResearchCase(case_id="CASE-ORDERS-01", endpoint=self.endpoint)

        attempt1 = ProbeAttempt(
            attempt_number=1,
            payload={"order_id": 100},
            status_code=403,
            response_preview="Forbidden",
        )
        attempt2 = ProbeAttempt(
            attempt_number=2,
            payload={"order_id": 100, "force": True},
            status_code=200,
            response_preview="Success",
        )

        case.add_attempt(attempt1)
        case.add_attempt(attempt2)

        history = ProbeAttemptEvidenceMapper.to_evidence_records(
            case=case,
            target_url=self.target_url,
            run_id="RUN-MAPPER-002",
            principal=self.principal,
        )

        self.assertEqual(len(history), 2)
        self.assertEqual(history[0].attempt_id, 1)
        self.assertEqual(history[0].response.status_code, 403)
        self.assertEqual(history[1].attempt_id, 2)
        self.assertEqual(history[1].response.status_code, 200)

    def test_03_attempt_number_invariant_enforced_by_case(self) -> None:
        """【契约 3】尝试计数物理不变量断言: attempts_count == len(case.attempts)"""
        case = ResearchCase(case_id="CASE-INVARIANT-01", endpoint=self.endpoint)

        # 外部传入错误的序号 (如 99 或断号)，add_attempt 必须强制修正为连续的 1, 2, 3
        bad_attempt1 = ProbeAttempt(
            attempt_number=99,
            payload={"a": 1},
            status_code=403,
            response_preview="err",
        )
        bad_attempt2 = ProbeAttempt(
            attempt_number=42,
            payload={"b": 2},
            status_code=200,
            response_preview="ok",
        )

        case.add_attempt(bad_attempt1)
        case.add_attempt(bad_attempt2)

        self.assertEqual(len(case.attempts), 2)
        self.assertEqual(case.attempts[0].attempt_number, 1)
        self.assertEqual(case.attempts[1].attempt_number, 2)


if __name__ == "__main__":
    unittest.main()
