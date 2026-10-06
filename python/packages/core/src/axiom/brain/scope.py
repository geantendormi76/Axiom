# -*- coding: utf-8 -*-
"""
Axiom 法定授权测试范围与交战规则 (Rules of Engagement, RoE) 门禁
对标 AD-07 (D7) 规范：支持显式外部授权凭证核验、只读优先策略与高危破坏性动作物理硬拦截。
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import List, Optional
from urllib.parse import urlparse


class OutOfScopeError(ValueError):
    """当尝试向授权测试范围外的目标主机/网络资产发包时抛出"""


class RoEBoundaryViolationError(ValueError):
    """当发包请求违反法定测试交战规则 (如命中排除黑名单路径、非授权危险动词) 时抛出"""


class AuthorizationPrerequisiteError(ValueError):
    """当尝试向外部生产目标发起实弹请求但缺失法定书面授权记录时抛出"""


class DestructiveActionBlockedError(RoEBoundaryViolationError):
    """当尝试在未授权破坏性动作的交战范围下调用 DELETE/DROP 等动作时抛出"""


@dataclass(frozen=True)
class CanaryAuthorizationRecord:
    """
    法定外部资产交战授权记录凭证 (Canary Authorization Record)
    对标 AD-07 (D7): 外部真实目标的物理发包必须具备明确的授权审计底账
    """
    authorization_id: str
    target_domain: str
    authorized_by: str
    authorized_at: str
    valid_until: str
    engagement_type: str = "READ_ONLY_CANARY"
    allow_destructive: bool = False
    notes: str = ""

    def is_valid_for(self, target: str) -> bool:
        """断言当前授权凭据是否合法覆盖目标主机"""
        tgt = target.lower().rstrip(".")
        auth_tgt = self.target_domain.lower().rstrip(".")
        return (tgt == auth_tgt) or tgt.endswith("." + auth_tgt)


@dataclass
class ResearchScope:
    """
    法定科研与测试授权边界
    默认策略安全铁律 (AD-07): allow_destructive 默认 False (只读优先，默认排除 DELETE)
    """
    target_domain: str
    included_subdomains: List[str] = field(default_factory=list)
    excluded_paths: List[str] = field(default_factory=list)
    allowed_methods: Optional[List[str]] = None
    authorization_boundary: str = "AUTHORIZED_ENGAGEMENT_ONLY"
    allow_destructive: bool = False
    authorization_record: Optional[CanaryAuthorizationRecord] = None

    def __post_init__(self) -> None:
        if self.allowed_methods is None:
            if self.allow_destructive:
                self.allowed_methods = ["GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS"]
            else:
                # 默认只读/非破坏性安全白名单：物理排除 DELETE
                self.allowed_methods = ["GET", "POST", "PUT", "PATCH", "HEAD", "OPTIONS"]
        else:
            self.allowed_methods = [m.upper().strip() for m in self.allowed_methods]

    def is_method_allowed(self, method: str) -> bool:
        methods = self.allowed_methods or []
        return method.upper() in [m.upper() for m in methods]

    def is_path_excluded(self, path: str) -> bool:
        clean_path = (path or "/").split("?")[0]
        for ex in self.excluded_paths:
            ex_pattern = ex.strip()
            if not ex_pattern:
                continue
            if clean_path == ex_pattern or clean_path.startswith(ex_pattern.rstrip("*")):
                return True
            if "*" in ex_pattern:
                prefix = ex_pattern.split("*")[0]
                if prefix and clean_path.startswith(prefix):
                    return True
        return False


class RoEEnforcementGate:
    """
    Invar 法定测试交战规则 (Rules of Engagement, RoE) 前置安全门禁
    对齐各大 Bug Bounty 与企业 SRC 法定授权：
    在物理网络发包前的最后一毫秒实施强制校验。凡越界资产、排除黑名单路径、非授权动词，绝对阻断！
    """

    @classmethod
    def assert_allowed(
        cls,
        url: str,
        method: str,
        scope: ResearchScope,
    ) -> None:
        parsed = urlparse(url)
        host = (parsed.hostname or "").lower()

        # 1. 域名资产授权边界校验 (Host Scope Check)
        tgt = scope.target_domain.lower()
        is_target = (host == tgt) or host.endswith("." + tgt)
        is_included = any(
            (host == s.lower()) or host.endswith("." + s.lower())
            for s in scope.included_subdomains
        )
        if not (is_target or is_included):
            raise OutOfScopeError(
                f"Host '{host}' is outside authorized engagement scope (Target: {scope.target_domain})"
            )

        # 2. 动词白名单与破坏性动作硬校验 (Allowed Methods & Destructive Action Check)
        m_upper = method.upper()
        if not scope.is_method_allowed(m_upper):
            if m_upper == "DELETE":
                raise DestructiveActionBlockedError(
                    f"HTTP Method 'DELETE' is disallowed by program rules (allow_destructive=False): {scope.allowed_methods}"
                )
            raise RoEBoundaryViolationError(
                f"HTTP Method '{m_upper}' is disallowed by program rules: {scope.allowed_methods}"
            )

        # 3. 排除路径黑名单校验 (Excluded Paths Check)
        path = parsed.path or "/"
        if scope.is_path_excluded(path):
            raise RoEBoundaryViolationError(
                f"Path '{path}' violates excluded paths constraint: {scope.excluded_paths}"
            )

        # 4. 外部实弹目标授权凭证覆盖性断言 (Fail-Closed)
        is_local = host in {"127.0.0.1", "localhost", "::1"}
        if not is_local:
            if scope.authorization_record is None:
                raise AuthorizationPrerequisiteError(
                    f"External target '{host}' has no authorization record; failing closed before any physical request"
                )
            if not scope.authorization_record.is_valid_for(host):
                raise AuthorizationPrerequisiteError(
                    f"Authorization record '{scope.authorization_record.authorization_id}' does not cover host '{host}'"
                )
