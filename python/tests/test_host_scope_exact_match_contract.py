# -*- coding: utf-8 -*-
"""
D7 主机授权精确匹配硬化契约 (Host Scope Exact-Match Contract)
--------------------------------------------------------------
验证：主域名授权默认只覆盖精确主机；子域名必须得到显式授权，
不能通过字符串后缀匹配 (endswith) 自动获得执行权限。

契约：
1. 授权根主机精确匹配时允许通过主机范围检查。
2. 仅授权 ikuai8.com 时，未显式授权的子域名必须拒绝。
3. 显式授权的子域名只能精确匹配；且必须同时列入运行时 ResearchScope。
4. 运行时范围 (included_subdomains) 只能收紧，不能扩大授权记录授予的范围。
5. 相似域名 (evil-ikuai8.com)、根域外 (ikuai8.com.evil.test) 必须拒绝。
6. 大小写、尾随点的规范化不能造成越界放行。
7. 无效主机名、通配符条目、畸形授权清单必须 Fail-Closed。

仅使用虚构主机名与进程内调用；不访问真实目标、不做 DNS。所有授权记录使用
静态、确定的 UTC 生效窗口 (2026-2027)，避免时间窗口抢先截断主机范围断言。
"""

import unittest

from axiom.brain.scope import (
    AuthorizationPrerequisiteError,
    CanaryAuthorizationRecord,
    OutOfScopeError,
    ResearchScope,
    RoEEnforcementGate,
)

# 静态、确定的 UTC 生效窗口（与现有 D6/加载器契约测试保持一致）。
_AUTH_AT = "2026-10-01T00:00:00Z"
_AUTH_UNTIL = "2027-10-01T00:00:00Z"


def _root_record(**kwargs) -> CanaryAuthorizationRecord:
    """构造一条根主机为 ikuai8.com 的只读金丝雀授权记录。"""
    kwargs.setdefault("authorization_id", "HOST-EXACT-001")
    kwargs.setdefault("target_domain", "ikuai8.com")
    kwargs.setdefault("authorized_by", "host-scope-contract")
    kwargs.setdefault("authorized_at", _AUTH_AT)
    kwargs.setdefault("valid_until", _AUTH_UNTIL)
    kwargs.setdefault("engagement_type", "READ_ONLY_CANARY")
    kwargs.setdefault("allow_destructive", False)
    return CanaryAuthorizationRecord(**kwargs)


class HostScopeExactMatchRecordTests(unittest.TestCase):
    """CanaryAuthorizationRecord.is_valid_for 精确匹配契约。"""

    def test_01_root_host_exact_match_succeeds(self) -> None:
        """契约 1：授权根主机精确匹配通过。"""
        rec = _root_record()
        self.assertTrue(rec.is_valid_for("ikuai8.com"))

    def test_02_unauthorized_subdomain_is_rejected(self) -> None:
        """契约 2：仅授权根域名时，未显式授权的子域名必须拒绝。"""
        rec = _root_record()
        self.assertFalse(rec.is_valid_for("app.ikuai8.com"))
        self.assertFalse(rec.is_valid_for("cloud.ikuai8.com"))

    def test_03_explicitly_authorized_subdomain_exact_match(self) -> None:
        """契约 3：显式授权的子域名精确匹配通过。"""
        rec = _root_record(authorized_subdomains=["app.ikuai8.com"])
        self.assertTrue(rec.is_valid_for("app.ikuai8.com"))
        # 但另一未授权子域名仍被拒绝。
        self.assertFalse(rec.is_valid_for("other.ikuai8.com"))

    def test_04_lookalike_and_out_of_root_rejected(self) -> None:
        """契约 5：相似域名与根域外主机必须拒绝。"""
        rec = _root_record()
        self.assertFalse(rec.is_valid_for("evil-ikuai8.com"))
        self.assertFalse(rec.is_valid_for("ikuai8.com.evil.test"))
        self.assertFalse(rec.is_valid_for("notikuai8.com"))

    def test_05_normalization_case_and_trailing_dot(self) -> None:
        """契约 6：大小写与尾随点的规范化不造成越界。"""
        rec = _root_record()
        # 根域名大小写 / 尾随点归一后仍精确匹配。
        self.assertTrue(rec.is_valid_for("IKUAI8.COM"))
        self.assertTrue(rec.is_valid_for("ikuai8.com."))
        self.assertTrue(rec.is_valid_for("IkUaI8.CoM."))
        # 尾随点归一后，精确子域仍精确匹配。
        sub = _root_record(authorized_subdomains=["app.ikuai8.com"])
        self.assertTrue(sub.is_valid_for("APP.IKUAI8.COM."))

    def test_06_invalid_subdomain_list_fails_closed(self) -> None:
        """契约 7：畸形授权清单必须 Fail-Closed。"""
        # 非列表类型。
        with self.assertRaises(ValueError):
            _root_record(authorized_subdomains="app.ikuai8.com")
        # 含非字符串条目。
        with self.assertRaises(ValueError):
            _root_record(authorized_subdomains=["app.ikuai8.com", 123])
        # 含空字符串 / 空白条目。
        with self.assertRaises(ValueError):
            _root_record(authorized_subdomains=[""])
        with self.assertRaises(ValueError):
            _root_record(authorized_subdomains=["   "])

    def test_07_wildcard_entry_rejected(self) -> None:
        """契约 7：通配符条目不被允许（仅接受完整主机名）。"""
        with self.assertRaises(ValueError):
            _root_record(authorized_subdomains=["app.*"])
        with self.assertRaises(ValueError):
            _root_record(authorized_subdomains=["*.ikuai8.com"])

    def test_08_out_of_root_entry_rejected(self) -> None:
        """契约 7：不属于授权根域下的子域名条目必须拒绝。"""
        with self.assertRaises(ValueError):
            _root_record(authorized_subdomains=["evil.com"])
        with self.assertRaises(ValueError):
            _root_record(authorized_subdomains=["notikuai8.com"])
        # 尾随点 / 大小写差异的归一之后仍须归属根域。
        with self.assertRaises(ValueError):
            _root_record(authorized_subdomains=["ikuai8.com.evil.test"])

    def test_09_invalid_hostname_fails_closed(self) -> None:
        """契约 7：无效主机名（含空格、非法字符）必须 Fail-Closed。"""
        with self.assertRaises(ValueError):
            _root_record(target_domain="bad host.com")
        with self.assertRaises(ValueError):
            _root_record(
                target_domain="ikuai8.com",
                authorized_subdomains=["bad host.ikuai8.com"],
            )


class HostScopeExactMatchRoEContractTests(unittest.TestCase):
    """RoEEnforcementGate 运行时范围与授权记录取交集契约。"""

    def _get(self, url: str, scope: ResearchScope) -> None:
        RoEEnforcementGate.assert_allowed(url=url, method="GET", scope=scope)

    def test_10_root_host_passes_roe(self) -> None:
        """契约 1：根主机精确匹配在 RoE 门禁放行。"""
        scope = ResearchScope(
            target_domain="ikuai8.com",
            authorization_record=_root_record(),
        )
        self._get("https://ikuai8.com/api/v1/version", scope)

    def test_11_unauthorized_subdomain_blocked_roe(self) -> None:
        """契约 2：未显式授权的子域名在 RoE 门禁被拒（AuthorizationPrerequisiteError）。"""
        scope = ResearchScope(
            target_domain="ikuai8.com",
            included_subdomains=["app.ikuai8.com"],
            authorization_record=_root_record(),
        )
        with self.assertRaises(AuthorizationPrerequisiteError):
            self._get("https://app.ikuai8.com/api/v1/version", scope)

    def test_12_authorized_subdomain_passes_only_with_runtime_inclusion(self) -> None:
        """契约 3：显式授权的子域名只有在运行时范围也包含时才放行。"""
        # 运行时范围包含 -> 放行。
        scope_included = ResearchScope(
            target_domain="ikuai8.com",
            included_subdomains=["app.ikuai8.com"],
            authorization_record=_root_record(authorized_subdomains=["app.ikuai8.com"]),
        )
        self._get("https://app.ikuai8.com/api/v1/version", scope_included)

        # 运行时范围不包含 -> 拒绝（运行时范围不能跳过显式子域授权）。
        # 运行时范围门禁先于授权记录门禁触发：主机未列入 included_subdomains
        # 时以 OutOfScopeError 拒绝。
        scope_excluded = ResearchScope(
            target_domain="ikuai8.com",
            included_subdomains=["other.ikuai8.com"],
            authorization_record=_root_record(authorized_subdomains=["app.ikuai8.com"]),
        )
        with self.assertRaises(OutOfScopeError):
            self._get("https://app.ikuai8.com/api/v1/version", scope_excluded)

    def test_13_runtime_scope_cannot_expand_authorization(self) -> None:
        """契约 4：运行时范围不能扩大授权记录授予的范围。"""
        # 授权记录未授权任何子域，但运行时范围声称包含 app.ikuai8.com。
        scope = ResearchScope(
            target_domain="ikuai8.com",
            included_subdomains=["app.ikuai8.com"],
            authorization_record=_root_record(),  # authorized_subdomains 默认空
        )
        with self.assertRaises(AuthorizationPrerequisiteError):
            self._get("https://app.ikuai8.com/api/v1/version", scope)

    def test_14_lookalike_blocked_roe(self) -> None:
        """契约 5：相似域名在 RoE 门禁被拒（OutOfScopeError）。"""
        scope = ResearchScope(
            target_domain="ikuai8.com",
            authorization_record=_root_record(),
        )
        with self.assertRaises(OutOfScopeError):
            self._get("https://evil-ikuai8.com/api/v1/version", scope)
        with self.assertRaises(OutOfScopeError):
            self._get("https://ikuai8.com.evil.test/api/v1/version", scope)

    def test_15_normalization_passes_roe(self) -> None:
        """契约 6：规范化后根主机在 RoE 门禁放行。"""
        scope = ResearchScope(
            target_domain="ikuai8.com",
            authorization_record=_root_record(),
        )
        self._get("https://IKUAI8.COM/api/v1/version", scope)
        self._get("https://ikuai8.com./api/v1/version", scope)


if __name__ == "__main__":
    unittest.main()
