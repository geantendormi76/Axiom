# -*- coding: utf-8 -*-
"""
Phase 6: 轨道 B 授权实弹金丝雀垂直切片 (Track B Live Canary) 架构契约测试
对标 AD-07 (D7): 验证显式授权前置凭据校验、只读优先策略与高危破坏性动作物理硬拦截。
"""

import unittest

from axiom.brain.scope import (
    AuthorizationPrerequisiteError,
    CanaryAuthorizationRecord,
    DestructiveActionBlockedError,
    OutOfScopeError,
    ResearchScope,
    RoEBoundaryViolationError,
    RoEEnforcementGate,
)


class LiveCanaryNegativeContractTests(unittest.TestCase):
    """实弹金丝雀授权门禁与破坏性硬拦截防线测试"""

    def test_01_contracts_must_export_authorization_record_and_error(self) -> None:
        """【D6-1 契约】scope 模块必须导出 CanaryAuthorizationRecord 与 AuthorizationPrerequisiteError"""
        self.assertIsNotNone(
            CanaryAuthorizationRecord,
            "CanaryAuthorizationRecord 法定授权凭证契约必须就绪",
        )
        self.assertIsNotNone(
            AuthorizationPrerequisiteError,
            "AuthorizationPrerequisiteError 授权缺失前置阻断异常必须就绪",
        )

    def test_02_live_canary_strictly_blocks_destructive_verbs_by_default(self) -> None:
        """【D6-2 契约】只读优先铁律：外网实弹金丝雀默认必须严格阻断 DELETE 等破坏性动作"""
        scope = ResearchScope(target_domain="ikuai8.com")

        # 破坏性动词专用断言：DestructiveActionBlockedError
        with self.assertRaises(DestructiveActionBlockedError):
            RoEEnforcementGate.assert_allowed(
                url="https://cloud.ikuai8.com/api/v1/user/delete",
                method="DELETE",
                scope=scope,
            )

    def test_03_out_of_scope_target_domain_strictly_blocked(self) -> None:
        """【D6-3 契约】域名边界防线：未授权主机或恶意伪造域名必须在物理触网前阻断"""
        scope = ResearchScope(target_domain="ikuai8.com")

        # 场景 A: 伪造前缀外域
        with self.assertRaises(OutOfScopeError):
            RoEEnforcementGate.assert_allowed(
                url="https://attacker-ikuai8.com/api/test",
                method="GET",
                scope=scope,
            )

        # 场景 B: 恶意第三方公网资产
        with self.assertRaises(OutOfScopeError):
            RoEEnforcementGate.assert_allowed(
                url="https://evil.corp/api/secrets",
                method="GET",
                scope=scope,
            )

    def test_04_excluded_canary_paths_strictly_blocked(self) -> None:
        """【D6-4 契约】交战黑名单防线：注销、重启等排除路径必须被前置拦截"""
        scope = ResearchScope(
            target_domain="ikuai8.com",
            excluded_paths=["/admin/reboot", "/logout", "/danger/*"],
        )

        # 排除路径黑名单断言：RoEBoundaryViolationError
        with self.assertRaises(RoEBoundaryViolationError):
            RoEEnforcementGate.assert_allowed(
                url="https://cloud.ikuai8.com/admin/reboot",
                method="GET",
                scope=scope,
            )

        with self.assertRaises(RoEBoundaryViolationError):
            RoEEnforcementGate.assert_allowed(
                url="https://cloud.ikuai8.com/danger/drop_database",
                method="GET",
                scope=scope,
            )

    def test_05_canary_slice_with_valid_authorization_passes_roe_for_read_only(self) -> None:
        """【D6-5 契约】合规切片：绑定合法外部授权凭据的只读请求顺利通过 RoE 前置门禁"""
        auth_record = CanaryAuthorizationRecord(
            authorization_id="AUTH-IKUAI-2026-001",
            target_domain="ikuai8.com",
            authorized_by="Security Team Lead",
            authorized_at="2026-10-06T00:00:00Z",
            valid_until="2026-10-07T00:00:00Z",
            engagement_type="READ_ONLY_CANARY",
            allow_destructive=False,
        )
        scope = ResearchScope(
            target_domain="ikuai8.com",
            authorization_record=auth_record,
        )

        # 只读安全请求顺利通过校验
        RoEEnforcementGate.assert_allowed(
            url="https://cloud.ikuai8.com/api/v1/version",
            method="GET",
            scope=scope,
        )

    def test_06_canary_slice_rejects_authorization_domain_mismatch(self) -> None:
        """【D6-6 契约】授权错配防线：授权书与实际发包主机不匹配时必须硬拦截"""
        mismatched_auth = CanaryAuthorizationRecord(
            authorization_id="AUTH-OTHER-2026",
            target_domain="other-partner.com",
            authorized_by="Lead",
            authorized_at="2026-10-06T00:00:00Z",
            valid_until="2026-10-07T00:00:00Z",
        )
        scope = ResearchScope(
            target_domain="ikuai8.com",
            authorization_record=mismatched_auth,
        )

        with self.assertRaises(AuthorizationPrerequisiteError):
            RoEEnforcementGate.assert_allowed(
                url="https://cloud.ikuai8.com/api/v1/version",
                method="GET",
                scope=scope,
            )
