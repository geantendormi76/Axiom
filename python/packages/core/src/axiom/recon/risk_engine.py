# -*- coding: utf-8 -*-
"""
Axiom 核心认知层：多维 API 风险量化评分与威胁决策推演引擎 (Risk Engine)
依据 HTTP 动词破坏力、路由路径语义与 AST 提炼出的真实参数，
进行确定性风险打分 (0.0 ~ 10.0) 并打上规范化安全标签。
"""

from __future__ import annotations

import re
from typing import List, Set

from axiom.ast.models import EndpointIR

# 敏感路径关键词表
SENSITIVE_PATH_KEYWORDS: Set[str] = {
    "admin", "auth", "login", "user", "order", "account", "role",
    "privilege", "token", "key", "secret", "config", "setting",
    "password", "pwd", "upload", "download", "backup", "dump",
    "export", "delete", "drop", "purge", "clear", "grant",
    "permission", "delegate", "session", "internal", "manage",
}

# 敏感参数关键词表
IDOR_KEYWORDS: Set[str] = {
    "id", "user_id", "userid", "uid", "account_id", "order_id",
    "doc_id", "tenant_id", "uuid", "member_id", "gwid",
}

CONFIRMATION_KEYWORDS: Set[str] = {
    "confirm", "force", "confirmation", "csrf", "csrf_token",
}

AUTH_PARAM_KEYWORDS: Set[str] = {
    "token", "secret", "key", "password", "pwd", "auth", "api_key",
}


class RiskEngine:
    """API 风险量化评分器"""

    @classmethod
    def evaluate(cls, endpoint: EndpointIR) -> EndpointIR:
        score = 0.0
        tags = set(endpoint.tags)

        # -------------------------------------------------------------
        # 1. HTTP 动作破坏力加权
        # -------------------------------------------------------------
        method = endpoint.method.upper()
        if method == "DELETE":
            score += 4.0
            tags.add("destructive")
        elif method in {"POST", "PUT", "PATCH"}:
            score += 2.5
            tags.add("state-changing")
        elif method == "GET":
            score += 1.0
        else:
            score += 0.5

        # -------------------------------------------------------------
        # 2. 路由路径语义敏感度加权
        # -------------------------------------------------------------
        path_lower = endpoint.path.lower()
        matched_path_kws = [kw for kw in SENSITIVE_PATH_KEYWORDS if kw in path_lower]
        if matched_path_kws:
            score += min(3.5, len(matched_path_kws) * 1.0)
            tags.add("sensitive-route")
            if any(k in path_lower for k in ("admin", "manage", "role", "privilege")):
                tags.add("admin")
            if any(k in path_lower for k in ("delete", "drop", "purge", "clear", "remove")):
                tags.add("destructive")

        # -------------------------------------------------------------
        # 3. AST 提炼出的真实参数敏感度加权
        # -------------------------------------------------------------
        param_score = 0.0
        for param in endpoint.extracted_params:
            p_lower = param.lower()
            # 3.1 越权标识符参数检测
            if any(k == p_lower or p_lower.endswith(f"_{k}") or p_lower.endswith(k) for k in IDOR_KEYWORDS):
                param_score += 1.25
                tags.add("idor-suspect")
            # 3.2 破坏性二次确认参数检测
            elif any(k == p_lower or k in p_lower for k in CONFIRMATION_KEYWORDS):
                param_score += 1.0
                tags.add("destructive")
            # 3.3 凭证/密钥参数检测
            elif any(k == p_lower or k in p_lower for k in AUTH_PARAM_KEYWORDS):
                param_score += 1.0
                tags.add("sensitive-param")

        score += min(2.5, param_score)

        # -------------------------------------------------------------
        # 4. 分值归一化与打标 (0.0 ~ 10.0)
        # -------------------------------------------------------------
        final_score = round(min(10.0, max(0.0, score)), 2)

        endpoint.risk_score = final_score
        endpoint.tags = sorted(list(tags))
        return endpoint

    @classmethod
    def evaluate_all(cls, endpoints: List[EndpointIR]) -> List[EndpointIR]:
        return [cls.evaluate(ep) for ep in endpoints]
