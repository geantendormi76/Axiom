# -*- coding: utf-8 -*-
"""
Axiom Stage 4: 跨 Run 证据隔离与历史对账契约测试套件 (Cross-Run Evidence Isolation Contract Tests)
对齐顶级安全顶会与形式化审计标准：
断言 Run A 的物理证据绝不能隐式跨轮次渗透到 Run B 的裁决中，
且历史证据若要被当前轮次采纳，必须满足五维严格采纳性一致性核验 (Admissibility Gate)。
"""
from __future__ import annotations

import unittest

from axiom.ast.models import EndpointIR
from axiom.evidence.models import (
    AuthPrincipal,
    CrossRunEvidenceAdmissibilityGate,
    CrossRunEvidenceLeakError,
    EvidenceAdmissibility,
    EvidenceAdmissibilityError,
    EvidenceRecord,
    EvidenceRef,
    HTTPRequestLog,
    HTTPResponseLog,
)
from axiom.oracle.invariant import InvariantEvaluator, SecurityInvariant


class CrossRunEvidenceIsolationContractTests(unittest.TestCase):
    def setUp(self) -> None:
        self.endpoint = EndpointIR(
            method="POST",
            path="/api/v1/orders/cancel",
            endpoint_id="POST:/api/v1/orders/cancel",
        )
        self.principal_victim = AuthPrincipal(
            principal_id="user_victim_1001",
            role="authenticated_user",
            tenant_id="tenant_alpha",
            token="token_alice_alpha",
            credential_fingerprint="fp:user_victim_1001:tenant_alpha",
        )
        self.principal_attacker = AuthPrincipal(
            principal_id="user_attacker_2002",
            role="authenticated_user",
            tenant_id="tenant_beta",
            token="token_bob_beta",
            credential_fingerprint="fp:user_attacker_2002:tenant_beta",
        )
        self.invariant = SecurityInvariant(
            invariant_type="auth_boundary",
            statement="Unauthorized users must receive 401/403 and cannot execute cancellation",
        )

        # 模拟 Run A：曾经在 Attempt #14 真实拿到 403 access_policy_denial
        self.evidence_run_a = EvidenceRecord(
            endpoint=self.endpoint,
            request=HTTPRequestLog(
                method="POST",
                url="https://api.ikuai8.com/api/v1/orders/cancel",
                headers={"Authorization": "Bearer token_bob_beta"},
            ),
            response=HTTPResponseLog(
                status_code=403,
                body_preview='{"code": 403, "msg": "access denied by tenant policy"}',
            ),
            run_id="RUN-A-20261003",
            task_id="TASK-ORDER-001",
            attempt_id=14,
            principal=self.principal_attacker,
        )

        # 模拟 Run B：当轮物理探测 Attempt #14 仅拿到 404 not_found
        self.evidence_run_b = EvidenceRecord(
            endpoint=self.endpoint,
            request=HTTPRequestLog(
                method="POST",
                url="https://api.ikuai8.com/api/v1/orders/cancel",
                headers={"Authorization": "Bearer token_bob_beta"},
            ),
            response=HTTPResponseLog(
                status_code=404,
                body_preview='{"error": "route not registered on this node"}',
            ),
            run_id="RUN-B-20261004",
            task_id="TASK-ORDER-001",
            attempt_id=14,
            principal=self.principal_attacker,
        )

    def test_01_evidence_record_has_first_class_provenance_and_hash(self) -> None:
        """【契约 1】EvidenceRecord 具备一等公民血统元数据与物理抗篡改哈希"""
        self.assertTrue(self.evidence_run_a.evidence_id.startswith("ev:RUN-A-20261003:14:"))
        self.assertEqual(len(self.evidence_run_a.content_hash), 64)
        self.assertEqual(self.evidence_run_a.short_id, self.evidence_run_a.content_hash[:8])
        self.assertIsNotNone(self.evidence_run_a.principal)
        self.assertEqual(self.evidence_run_a.principal.principal_id, "user_attacker_2002")

    def test_02_same_run_evidence_resolves_as_current_run_only(self) -> None:
        """【契约 2】当前 Run 内部证据引用默认为 CURRENT_RUN_ONLY，合法可用"""
        ref_b = self.evidence_run_b.make_ref(current_run_id="RUN-B-20261004")
        self.assertEqual(ref_b.admissibility, EvidenceAdmissibility.CURRENT_RUN_ONLY)
        self.assertTrue(ref_b.is_current_run(current_run_id="RUN-B-20261004"))
        self.assertFalse(ref_b.is_current_run(current_run_id="RUN-A-20261003"))

        verified_ref = CrossRunEvidenceAdmissibilityGate.verify_admissibility(
            evidence_ref=ref_b,
            source_evidence=self.evidence_run_b,
            current_run_id="RUN-B-20261004",
            allow_cross_run=False,
        )
        self.assertEqual(verified_ref.admissibility, EvidenceAdmissibility.CURRENT_RUN_ONLY)
        # 断言可以通过准入门禁
        CrossRunEvidenceAdmissibilityGate.assert_admissible(verified_ref)

    def test_03_cross_run_evidence_cannot_leak_implicitly_into_current_run(self) -> None:
        """【契约 3（核心防线）】未经显式声明的跨 Run 证据隐式解析必须直接抛出 CrossRunEvidenceLeakError"""
        ref_a_raw = self.evidence_run_a.make_ref(current_run_id="RUN-A-20261003")
        with self.assertRaises(CrossRunEvidenceLeakError) as ctx:
            CrossRunEvidenceAdmissibilityGate.verify_admissibility(
                evidence_ref=ref_a_raw,
                source_evidence=self.evidence_run_a,
                current_run_id="RUN-B-20261004",  # 当前是 Run B
                allow_cross_run=False,             # 未显式允许跨轮次
            )
        self.assertIn("Implicit cross-run evidence contamination blocked", str(ctx.exception))

    def test_04_explicit_cross_run_reference_succeeds_when_all_invariants_satisfied(self) -> None:
        """【契约 4】显式声明并满足端点与内容哈希完全一致时，核验晋升为 CROSS_RUN_EXPLICIT"""
        self.assertIsNotNone(self.evidence_run_a.principal)
        ref_a_explicit = EvidenceRef(
            evidence_id=self.evidence_run_a.evidence_id,
            relation="HISTORICAL_BASELINE",
            admissibility=EvidenceAdmissibility.CURRENT_RUN_ONLY,
            expected_content_hash=self.evidence_run_a.content_hash,
            endpoint_id="POST:/api/v1/orders/cancel",
            contract_version="1.0.0",
            auth_context_fingerprint=self.evidence_run_a.principal.credential_fingerprint,
        )

        verified = CrossRunEvidenceAdmissibilityGate.verify_admissibility(
            evidence_ref=ref_a_explicit,
            source_evidence=self.evidence_run_a,
            current_run_id="RUN-B-20261004",
            allow_cross_run=True,  # 显式授权跨轮次
        )
        self.assertEqual(verified.admissibility, EvidenceAdmissibility.CROSS_RUN_EXPLICIT)
        CrossRunEvidenceAdmissibilityGate.assert_admissible(verified)

    def test_05_cross_run_reference_hash_mismatch_is_rejected(self) -> None:
        """【契约 5】跨轮次证据物理哈希一旦不匹配，强制拒绝并抛出 EvidenceAdmissibilityError"""
        self.assertIsNotNone(self.evidence_run_a.principal)
        ref_a_tampered = EvidenceRef(
            evidence_id=self.evidence_run_a.evidence_id,
            expected_content_hash="tampered_hash_0000000000000000000000000000000000000000000000000000",
            endpoint_id="POST:/api/v1/orders/cancel",
            contract_version="1.0.0",
            auth_context_fingerprint=self.evidence_run_a.principal.credential_fingerprint,
        )

        with self.assertRaises(EvidenceAdmissibilityError) as ctx:
            CrossRunEvidenceAdmissibilityGate.verify_admissibility(
                evidence_ref=ref_a_tampered,
                source_evidence=self.evidence_run_a,
                current_run_id="RUN-B-20261004",
                allow_cross_run=True,
            )
        self.assertIn("Content hash tampering detected", str(ctx.exception))

    def test_06_current_verdict_strictly_forbids_rejected_cross_run_references(self) -> None:
        """【契约 6】裁决准入门禁：当前裁决若引用了 CROSS_RUN_REJECTED 证据，一票否决"""
        rejected_ref = EvidenceRef(
            evidence_id=self.evidence_run_a.evidence_id,
            admissibility=EvidenceAdmissibility.CROSS_RUN_REJECTED,
        )
        with self.assertRaises(EvidenceAdmissibilityError) as ctx:
            CrossRunEvidenceAdmissibilityGate.assert_admissible(rejected_ref)
        self.assertIn("CROSS_RUN_REJECTED and cannot support any active finding", str(ctx.exception))

    def test_07_state_freshness_isolation_run_a_confirmed_run_b_inconclusive(self) -> None:
        """【契约 7（总体验收）】Run A 即使 confirmed，Run B 测出 404 也绝不沿用历史证据，物理状态保鲜"""
        # Run A: 物理 403 -> confirmed
        eval_a = InvariantEvaluator.evaluate(
            endpoint=self.endpoint,
            invariant=self.invariant,
            status_code=self.evidence_run_a.response.status_code,
            headers=self.evidence_run_a.response.headers,
            payload={}, response_text=self.evidence_run_a.response.body_preview,
        )
        self.assertEqual(eval_a.status, "confirmed")

        # Run B: 物理 404 -> 必须诚实为 inconclusive，不受 Run A 物理存在影响
        eval_b = InvariantEvaluator.evaluate(
            endpoint=self.endpoint,
            invariant=self.invariant,
            status_code=self.evidence_run_b.response.status_code,
            headers=self.evidence_run_b.response.headers,
            payload={}, response_text=self.evidence_run_b.response.body_preview,
        )
        self.assertEqual(eval_b.status, "inconclusive")

        # 尝试将 Run A 的证据强制塞给 Run B 的裁决上下文，必须被一票否决拦截
        ref_a_implicit = self.evidence_run_a.make_ref(current_run_id="RUN-A-20261003")
        with self.assertRaises(CrossRunEvidenceLeakError):
            CrossRunEvidenceAdmissibilityGate.verify_admissibility(
                evidence_ref=ref_a_implicit,
                source_evidence=self.evidence_run_a,
                current_run_id="RUN-B-20261004",
                allow_cross_run=False,
            )


if __name__ == "__main__":
    unittest.main()
