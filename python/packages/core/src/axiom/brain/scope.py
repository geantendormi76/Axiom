# -*- coding: utf-8 -*-
"""
Axiom 法定授权测试范围与交战规则 (Rules of Engagement, RoE) 门禁 (100% Invar 原装)
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import List, Optional
from urllib.parse import urlparse


class OutOfScopeError(ValueError):
    """当尝试向授权测试范围外的目标主机/网络资产发包时抛出"""


class RoEBoundaryViolationError(ValueError):
    """当发包请求违反法定测试交战规则 (如命中排除黑名单路径、非授权危险动词) 时抛出"""


@dataclass
class ResearchScope:
    """法定科研与测试授权边界"""
    target_domain: str
    included_subdomains: List[str] = field(default_factory=list)
    excluded_paths: List[str] = field(default_factory=list)
    allowed_methods: List[str] = field(
        default_factory=lambda: ["GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS"]
    )
    authorization_boundary: str = "AUTHORIZED_ENGAGEMENT_ONLY"

    def is_method_allowed(self, method: str) -> bool:
        return method.upper() in [m.upper() for m in self.allowed_methods]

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

        # 2. 动词白名单校验 (Allowed Methods Check)
        m_upper = method.upper()
        if not scope.is_method_allowed(m_upper):
            raise RoEBoundaryViolationError(
                f"HTTP Method '{m_upper}' is disallowed by program rules: {scope.allowed_methods}"
            )

        # 3. 排除路径黑名单校验 (Excluded Paths Check)
        path = parsed.path or "/"
        if scope.is_path_excluded(path):
            raise RoEBoundaryViolationError(
                f"Path '{path}' violates excluded paths constraint: {scope.excluded_paths}"
            )
