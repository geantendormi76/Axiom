# -*- coding: utf-8 -*-
"""Axiom 认知假说与安全不变量契约实体 (100% Invar 原装)"""
from __future__ import annotations

from dataclasses import asdict, dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional, Set

from axiom.ast.models import EndpointIR

# 100% Invar 原装 IDOR_KEYWORDS 领域常量定义
IDOR_KEYWORDS: Set[str] = {
    "id", "user_id", "userid", "uid", "account_id", "order_id",
    "doc_id", "tenant_id", "uuid", "member_id", "gwid",
}


class EvidenceSufficiency(str, Enum):
    """
    Invar 证据充分性契约 (Evidence Sufficiency Contract)
    正交区分观测证据对安全不变量的证明力度，杜绝将 405/404 等边缘状态过度推断为完整安全证明
    """
    SUFFICIENT = "SUFFICIENT"      # 充分闭环：直接观测到确凿的鉴权拦截(401/403)或实锤击穿(200)
    PARTIAL = "PARTIAL"            # 局部证据：仅触达动词策略(405)或边缘层，未达深度认证层
    INSUFFICIENT = "INSUFFICIENT"  # 证据不足：404资源不存在、AST模板${...}未展开、异常断流

@dataclass(frozen=True)
class ResearchDecision:
    status: str
    rationale: str
    sufficiency: EvidenceSufficiency = EvidenceSufficiency.SUFFICIENT

@dataclass(frozen=True)
class SecurityInvariant:
    invariant_type: str
    statement: str

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class InvariantEvaluation:
    invariant_type: str
    status: str
    rationale: str
    sufficiency: EvidenceSufficiency = EvidenceSufficiency.SUFFICIENT


@dataclass(frozen=True)
class Hypothesis:
    hypothesis_id: str
    statement: str
    rationale: str = ""
    status: str = "PROPOSED"
    evidence_notes: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class ResearchCase:
    case_id: str
    endpoint: EndpointIR
    invariants: List[SecurityInvariant] = field(default_factory=list)
    hypotheses: List[Hypothesis] = field(default_factory=list)

    def add_invariant(self, invariant: SecurityInvariant) -> None:
        self.invariants.append(invariant)

    def add_hypothesis(self, hypothesis: Hypothesis) -> None:
        self.hypotheses.append(hypothesis)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "case_id": self.case_id,
            "endpoint": self.endpoint.to_dict(),
            "invariants": [inv.to_dict() for inv in self.invariants],
            "hypotheses": [h.to_dict() for h in self.hypotheses],
        }


class HypothesisEngine:
    """
    Invar 认知层：安全研究假设自主推演与验证状态机 (Hypothesis Reasoning & Verification Engine)
    负责先验假设推演、用例绑定、以及根据底层不变量事实执行假设证实 (VERIFIED) 与证伪 (REFUTED) 决算
    """

    @classmethod
    def generate_hypotheses(cls, endpoint: EndpointIR) -> List[Hypothesis]:
        hypotheses: List[Hypothesis] = []

        # 1. 越权与属主隔离假设 (IDOR / BOLA)
        matched_id_params = [
            p for p in endpoint.extracted_params
            if any(k in p.lower() for k in IDOR_KEYWORDS)
        ]
        if matched_id_params:
            param_names = ", ".join(matched_id_params)
            hypotheses.append(
                Hypothesis(
                    hypothesis_id="H-IDOR-1",
                    statement="对象标识符参数可能允许跨租户/跨用户越权访问",
                    rationale=f"静态参数提取中检测到直接客户端可控的属主标识符参数 [{param_names}]，后端可能缺失会话鉴权强绑定",
                    status="PROPOSED",
                )
            )

        # 2. 敏感管理路由认证边界假设 (Broken Authentication)
        is_sensitive = (
            "sensitive-route" in endpoint.tags
            or "admin" in endpoint.tags
            or any(
                k in endpoint.path.lower()
                for k in ["admin", "manage", "config", "audit", "private"]
            )
        )
        if is_sensitive:
            hypotheses.append(
                Hypothesis(
                    hypothesis_id="H-AUTH-1",
                    statement="特权管理路由可能缺失有效认证或未强制校验凭证",
                    rationale=f"路径 [{endpoint.path}] 被打上敏感特权路由标签，前端包显式引用可能存在未授权直接放行风险",
                    status="PROPOSED",
                )
            )

        # 3. 高危破坏性动作二次确认防护假设 (Missing Confirmation Guard)
        is_destructive = (
            endpoint.method.upper() == "DELETE"
            or "destructive" in endpoint.tags
            or any(
                k in endpoint.path.lower()
                for k in ["delete", "batch", "drop", "purge", "clear", "remove"]
            )
        )
        if is_destructive:
            hypotheses.append(
                Hypothesis(
                    hypothesis_id="H-DESTRUCT-1",
                    statement="破坏性操作可能在缺失二次确认参数的情况下被直接执行",
                    rationale=f"检测到高危破坏性动作 [{endpoint.method.upper()} {endpoint.path}]，需验证是否存在 confirm 防护校验",
                    status="PROPOSED",
                )
            )

        return hypotheses

    @classmethod
    def attach_to_case(cls, case: ResearchCase) -> ResearchCase:
        """
        为研究案例自动推导并一键绑定候选假设清单
        """
        hypotheses = cls.generate_hypotheses(case.endpoint)
        for h in hypotheses:
            case.add_hypothesis(h)
        return case

    @classmethod
    def resolve_hypotheses(
        cls,
        case: ResearchCase,
        evaluations: List[InvariantEvaluation],
    ) -> List[Hypothesis]:
        """
        将底层不变量事实检验结果对账至用例假设，完成假设生命周期状态跃迁
        """
        resolved: List[Hypothesis] = []
        eval_map = {e.invariant_type: e for e in evaluations}

        for h in case.hypotheses:
            new_status = h.status
            notes = h.evidence_notes

            # 决算破坏性动作假设
            if h.hypothesis_id.startswith("H-DESTRUCT"):
                if "destructive_confirmation" in eval_map:
                    ev = eval_map["destructive_confirmation"]
                    if ev.status == "vulnerable":
                        new_status = "VERIFIED"
                        notes = ev.rationale
                    elif ev.status == "confirmed":
                        new_status = "REFUTED"
                        notes = ev.rationale
                    elif ev.status == "inconclusive":
                        new_status = "INCONCLUSIVE"
                        notes = ev.rationale

            # 决算特权路由认证假设
            elif h.hypothesis_id.startswith("H-AUTH"):
                if "auth_boundary" in eval_map:
                    ev = eval_map["auth_boundary"]
                    if ev.status == "vulnerable":
                        new_status = "VERIFIED"
                        notes = ev.rationale
                    elif ev.status == "confirmed":
                        new_status = "REFUTED"
                        notes = ev.rationale
                    elif ev.status == "inconclusive":
                        new_status = "INCONCLUSIVE"
                        notes = ev.rationale

            # 决算水平越权假设
            elif h.hypothesis_id.startswith("H-IDOR"):
                if "idor_boundary" in eval_map:
                    ev = eval_map["idor_boundary"]
                    if ev.status == "vulnerable":
                        new_status = "VERIFIED"
                        notes = ev.rationale
                    elif ev.status == "confirmed":
                        new_status = "REFUTED"
                        notes = ev.rationale
                    elif ev.status == "inconclusive":
                        new_status = "INCONCLUSIVE"
                        notes = ev.rationale

            resolved.append(
                Hypothesis(
                    hypothesis_id=h.hypothesis_id,
                    statement=h.statement,
                    rationale=h.rationale,
                    status=new_status,
                    evidence_notes=notes,
                )
            )

        case.hypotheses = resolved
        return resolved
