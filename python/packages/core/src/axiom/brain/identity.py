# -*- coding: utf-8 -*-
"""
Axiom 多主体身份上下文矩阵与租户隔离契约 (100% Invar 原装)
对标顶级 API 安全标准 (OWASP API Top 10 BOLA/BFLA 与 Strix/Claude-Red SOP):
将匿名访客、普通用户、租户 A/B、管理员抽象为一等规范身份对象，
提供跨租户横向越权矩阵的精准差分断言。
"""
from __future__ import annotations

from dataclasses import asdict, dataclass, field
import hashlib
import json
from typing import Any, Dict, List, Optional


class TenantIsolationViolationError(ValueError):
    """当检测到跨租户/跨主体数据泄露与边界击穿时抛出"""


@dataclass
class AuthPrincipal:
    """
    一等强类型认证主体画像 (First-Class Authentication Principal)
    明确威胁与访问发起者的主体角色、所属租户、凭证指纹与会话上下文
    """
    principal_id: str
    role: str = "authenticated_user"  # "anonymous", "authenticated_user", "tenant_admin", "superadmin"
    tenant_id: Optional[str] = None
    token: Optional[str] = None
    credential_fingerprint: str = ""
    session_metadata: Dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if not self.credential_fingerprint:
            raw = self.token if self.token else f"{self.role}:{self.principal_id}:{self.tenant_id}"
            digest = hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]
            self.credential_fingerprint = f"fp:{digest}"

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> AuthPrincipal:
        return cls(**data)


@dataclass(frozen=True)
class TenantIsolationResult:
    """租户多主体隔离断言结果事实"""
    is_isolated: bool
    verdict: str  # "DEFENSE_HELD" or "VULNERABLE"
    rationale: str
    leaked_tenant: Optional[str] = None
    observed_attacker_tenant: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class IdentityMatrix:
    """
    多主体身份矩阵调度器 (Identity Matrix)
    负责多角色、跨租户与匿名主体的生命周期编排与多主体差分断言
    """
    principals: List[AuthPrincipal] = field(default_factory=list)
    default_victim_id: Optional[str] = None
    default_attacker_id: Optional[str] = None

    def get_principal(self, principal_id: str) -> AuthPrincipal:
        for p in self.principals:
            if p.principal_id == principal_id:
                return p
        raise KeyError(f"Principal '{principal_id}' not found in IdentityMatrix")

    def get_attacker(self) -> AuthPrincipal:
        if self.default_attacker_id:
            return self.get_principal(self.default_attacker_id)
        for p in self.principals:
            if "attacker" in p.principal_id.lower():
                return p
        for p in self.principals:
            if p.role != "anonymous":
                return p
        raise KeyError("No attacker principal configured in IdentityMatrix")

    def get_victim(self) -> AuthPrincipal:
        if self.default_victim_id:
            return self.get_principal(self.default_victim_id)
        for p in self.principals:
            if "victim" in p.principal_id.lower() or "owner" in p.principal_id.lower():
                return p
        if self.principals:
            return self.principals[0]
        raise KeyError("No victim principal configured in IdentityMatrix")

    def get_anonymous(self) -> AuthPrincipal:
        for p in self.principals:
            if p.role == "anonymous":
                return p
        return AuthPrincipal(principal_id="anonymous_default", role="anonymous")

    def assert_tenant_isolation(
        self,
        victim_principal: AuthPrincipal,
        victim_response: str,
        attacker_principal: AuthPrincipal,
        attacker_response: str,
        attacker_status_code: int,
    ) -> TenantIsolationResult:
        # 1. 攻击者被明确拦截
        if attacker_status_code in {401, 403}:
            return TenantIsolationResult(
                is_isolated=True,
                verdict="DEFENSE_HELD",
                rationale=f"服务端返回 HTTP {attacker_status_code}，跨租户未授权访问被安全拦截",
            )

        # 2. 攻击者 200 成功响应：深度对象与租户上下文解析
        v_tenant = victim_principal.tenant_id
        a_tenant = attacker_principal.tenant_id

        is_leaked = False
        leak_reasons: List[str] = []

        try:
            v_json = json.loads(victim_response)
            a_json = json.loads(attacker_response)
            if isinstance(v_json, dict) and isinstance(a_json, dict):
                if v_tenant and a_tenant and v_tenant != a_tenant:
                    a_reported_tenant = a_json.get("tenant") or a_json.get("tenant_id")
                    if a_reported_tenant == v_tenant:
                        is_leaked = True
                        leak_reasons.append(f"Victim tenant '{v_tenant}' returned to attacker from '{a_tenant}'")

                for k, v in v_json.items():
                    if k in a_json and a_json[k] == v:
                        if any(s in k.lower() for s in ["secret", "token", "password", "order_id", "balance", "private"]):
                            if v_tenant and a_tenant and v_tenant != a_tenant:
                                is_leaked = True
                                leak_reasons.append(f"Victim private field '{k}={v}' exposed to attacker")
        except Exception:
            pass

        if is_leaked:
            rationale = f"Cross-tenant data leakage detected: {'; '.join(leak_reasons)}"
            return TenantIsolationResult(
                is_isolated=False,
                verdict="VULNERABLE",
                rationale=rationale,
                leaked_tenant=v_tenant,
                observed_attacker_tenant=a_tenant,
            )

        return TenantIsolationResult(
            is_isolated=True,
            verdict="DEFENSE_HELD",
            rationale="攻击者未获取到受害者租户专属数据与核心实体，租户隔离守住",
        )
