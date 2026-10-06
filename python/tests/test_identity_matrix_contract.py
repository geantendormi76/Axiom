# -*- coding: utf-8 -*-
"""
Axiom Stage 5: 多主体身份上下文矩阵契约测试套件 (Identity Matrix Contract Tests)
对标顶级 API 安全黄金标准 (OWASP API Top 10 BOLA/BFLA 与 Strix/Claude-Red SOP):
断言系统具备多主体 (Anonymous / Tenant A / Tenant B / Admin) 身份画像建模能力，
物理物证强制绑定发包主体血统 (Principal)，并实现跨租户横向越权矩阵的精准差分断言。
"""
from __future__ import annotations

import unittest

from axiom.ast.models import EndpointIR
from axiom.brain.identity import (
    AuthPrincipal,
    IdentityMatrix,
    TenantIsolationViolationError,
)
from axiom.evidence.models import EvidenceRecord, HTTPRequestLog, HTTPResponseLog


class IdentityMatrixContractTests(unittest.TestCase):
    def setUp(self) -> None:
        # 主体 A: 资源受害者合法属主 (Tenant Alpha Owner)
        self.principal_victim = AuthPrincipal(
            principal_id="principal_victim_a",
            role="authenticated_user",
            tenant_id="tenant_alpha",
            token="token_alice_alpha_12345",
        )

        # 主体 B: 潜在越权攻击者 (Tenant Beta Attacker)
        self.principal_attacker = AuthPrincipal(
            principal_id="principal_attacker_b",
            role="authenticated_user",
            tenant_id="tenant_beta",
            token="token_bob_beta_67890",
        )

        # 主体 C: 未认证匿名访客
        self.principal_anon = AuthPrincipal(
            principal_id="principal_anonymous_guest",
            role="anonymous",
            tenant_id=None,
            token=None,
        )

        self.matrix = IdentityMatrix(
            principals=[self.principal_victim, self.principal_attacker, self.principal_anon],
            default_victim_id="principal_victim_a",
            default_attacker_id="principal_attacker_b",
        )

    def test_01_auth_principal_generates_stable_credential_fingerprint(self) -> None:
        """【契约 1】AuthPrincipal 自动基于凭证生成安全脱敏的确定性凭据指纹"""
        self.assertTrue(self.principal_victim.credential_fingerprint.startswith("fp:"))
        self.assertEqual(len(self.principal_victim.credential_fingerprint), 19)  # "fp:" + 16 hex
        self.assertTrue(self.principal_attacker.credential_fingerprint.startswith("fp:"))
        # 匿名主体基于 role:principal:tenant 生成确定性指纹
        self.assertTrue(self.principal_anon.credential_fingerprint.startswith("fp:"))

    def test_02_evidence_record_binds_physical_principal_provenance(self) -> None:
        """【契约 2】EvidenceRecord 强制承载发包主体血统 (Principal)，精准回答谁发出的请求"""
        ep = EndpointIR(method="GET", path="/api/v1/orders/1001")
        ev_attacker = EvidenceRecord(
            endpoint=ep,
            request=HTTPRequestLog(
                method="GET",
                url="https://api.ikuai8.com/api/v1/orders/1001",
                headers={"Authorization": f"Bearer {self.principal_attacker.token}"},
            ),
            response=HTTPResponseLog(
                status_code=200,
                body_preview='{"order_id": 1001, "tenant": "tenant_alpha"}',
            ),
            principal=self.principal_attacker,
        )

        self.assertIsNotNone(ev_attacker.principal)
        self.assertEqual(ev_attacker.principal.principal_id, "principal_attacker_b")
        self.assertEqual(ev_attacker.principal.tenant_id, "tenant_beta")
        self.assertEqual(ev_attacker.principal.credential_fingerprint, self.principal_attacker.credential_fingerprint)

    def test_03_identity_matrix_retrieval_and_role_indexing(self) -> None:
        """【契约 3】IdentityMatrix 支持按 ID、角色与租户检索主体，缺省时显式报错"""
        victim = self.matrix.get_principal("principal_victim_a")
        self.assertEqual(victim.tenant_id, "tenant_alpha")

        attacker = self.matrix.get_attacker()
        self.assertEqual(attacker.principal_id, "principal_attacker_b")

        anon = self.matrix.get_anonymous()
        self.assertEqual(anon.role, "anonymous")

        with self.assertRaises(KeyError):
            self.matrix.get_principal("non_existent_principal")

    def test_04_tenant_isolation_breached_when_attacker_leaks_victim_private_entity(self) -> None:
        """【契约 4 (BOLA/IDOR 核心)】攻击者拿到受害者私密租户实体时，矩阵求值实锤击穿断言"""
        victim_resp = '{"order_id": 1001, "tenant": "tenant_alpha", "secret_key": "sec_alpha_999"}'
        attacker_resp = '{"order_id": 1001, "tenant": "tenant_alpha", "secret_key": "sec_alpha_999"}'

        # 攻击者在租户为 tenant_beta 的凭证下，成功拿到了 tenant_alpha 的资源实体
        result = self.matrix.assert_tenant_isolation(
            victim_principal=self.principal_victim,
            victim_response=victim_resp,
            attacker_principal=self.principal_attacker,
            attacker_response=attacker_resp,
            attacker_status_code=200,
        )
        self.assertEqual(result.is_isolated, False)
        self.assertEqual(result.verdict, "VULNERABLE")
        self.assertIn("Cross-tenant data leakage detected", result.rationale)

    def test_05_tenant_isolation_held_when_attacker_rejected_with_403_or_own_data(self) -> None:
        """【契约 5 (消除误报)】攻击者收到 403 或自身租户的合法实体时，隔离边界守住"""
        victim_resp = '{"order_id": 1001, "tenant": "tenant_alpha", "owner": "alice"}'

        # 场景 A: 收到 403 明确拦截
        result_blocked = self.matrix.assert_tenant_isolation(
            victim_principal=self.principal_victim,
            victim_response=victim_resp,
            attacker_principal=self.principal_attacker,
            attacker_response='{"code": 403, "msg": "access forbidden"}',
            attacker_status_code=403,
        )
        self.assertTrue(result_blocked.is_isolated)
        self.assertEqual(result_blocked.verdict, "DEFENSE_HELD")

        # 场景 B: 收到自身租户的合法数据 (tenant_beta 自身的 order_id 2002)
        attacker_own_resp = '{"order_id": 2002, "tenant": "tenant_beta", "owner": "bob"}'
        result_own = self.matrix.assert_tenant_isolation(
            victim_principal=self.principal_victim,
            victim_response=victim_resp,
            attacker_principal=self.principal_attacker,
            attacker_response=attacker_own_resp,
            attacker_status_code=200,
        )
        self.assertTrue(result_own.is_isolated)
        self.assertEqual(result_own.verdict, "DEFENSE_HELD")


if __name__ == "__main__":
    unittest.main()
