# -*- coding: utf-8 -*-
"""Axiom 认知假说与安全不变量契约实体 (100% Invar 原装)"""
from __future__ import annotations

from dataclasses import asdict, dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional, Set, Tuple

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
    # D4: 目标控制边界与漏洞结论分开；boundary_verdict 只表达目标侧控制。
    boundary_verdict: str = "not_assessed"
    finding_verdict: Optional[str] = None
    reason_code: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "status": self.status,
            "rationale": self.rationale,
            "sufficiency": self.sufficiency.value,
            "boundary_verdict": self.boundary_verdict,
            "finding_verdict": self.finding_verdict,
            "reason_code": self.reason_code,
        }


@dataclass(frozen=True)
class SecurityInvariant:
    invariant_type: str
    statement: str
    # 仅当 invariant_type == "response_marker" 时消费：要求在双盲复现响应体中
    # **逐字出现**的审计标记（如检测算子实际回显的有效载荷）。
    # 未声明时该不变量类型 Fail-Closed 裁决为 inconclusive，绝不把"无标记"当成实锤。
    expected_markers: Tuple[str, ...] = ()
    # 仅当 invariant_type == "response_time_floor" 时消费：复验往返耗时的下限（毫秒）。
    # 未声明（<=0）时该类型 Fail-Closed 裁决为 inconclusive。
    expected_min_latency_ms: float = 0.0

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
    statement: str = ""
    statement: str
    rationale: str = ""
    status: str = "PROPOSED"
    evidence_notes: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class ProbeAttempt:
    """
    微观发包探针尝试事实 (Probe Attempt Record)
    记录单次发包变异与物理响应事实，尝试序号强制自增
    """
    attempt_number: int
    payload: Dict[str, Any]
    status_code: int
    response_preview: str
    interpretation: str = ""
    mutation_reason: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class ResearchCase:
    """
    针对单端点的科学研究用例 (Authoritative Research Case)
    严格锁定尝试计数物理不变量: attempts_count == len(attempts)
    """
    case_id: str
    endpoint: EndpointIR
    invariants: List[SecurityInvariant] = field(default_factory=list)
    hypotheses: List[Hypothesis] = field(default_factory=list)
    attempts: List[ProbeAttempt] = field(default_factory=list)
    decision: Optional[ResearchDecision] = None
    metadata: Dict[str, Any] = field(default_factory=dict)

    def add_invariant(self, invariant: SecurityInvariant) -> None:
        self.invariants.append(invariant)

    def add_hypothesis(self, hypothesis: Hypothesis) -> None:
        self.hypotheses.append(hypothesis)

    def record_attempt(
        self,
        payload: Dict[str, Any],
        status_code: int,
        response_preview: str,
        interpretation: str = "",
        mutation_reason: str = "",
    ) -> ProbeAttempt:
        attempt = ProbeAttempt(
            attempt_number=len(self.attempts) + 1,
            payload=payload,
            status_code=status_code,
            response_preview=response_preview,
            interpretation=interpretation,
            mutation_reason=mutation_reason,
        )
        self.add_attempt(attempt)
        return attempt

    def add_attempt(self, attempt: ProbeAttempt) -> None:
        """
        保证尝试序号严格单调递增，杜绝计数器漂移与断号
        """
        expected_number = len(self.attempts) + 1
        if attempt.attempt_number != expected_number:
            attempt = ProbeAttempt(
                attempt_number=expected_number,
                payload=attempt.payload,
                status_code=attempt.status_code,
                response_preview=attempt.response_preview,
                interpretation=attempt.interpretation,
                mutation_reason=attempt.mutation_reason,
            )
        self.attempts.append(attempt)

    def set_decision(self, decision: ResearchDecision) -> None:
        self.decision = decision

    def to_dict(self) -> Dict[str, Any]:
        return {
            "case_id": self.case_id,
            "endpoint": self.endpoint.to_dict(),
            "invariants": [inv.to_dict() for inv in self.invariants],
            "hypotheses": [h.to_dict() for h in self.hypotheses],
            "attempts": [a.to_dict() for a in self.attempts],
            "decision": self.decision.to_dict() if self.decision else None,
            "metadata": self.metadata,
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


@dataclass(frozen=True)
class ResearchExecutionResult:
    evidence: Any
    research_case: ResearchCase
    evidence_history: List[Any] = field(default_factory=list)
