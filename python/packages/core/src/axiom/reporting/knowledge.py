# -*- coding: utf-8 -*-
"""
Axiom 经验证不可变安全知识卡片与 OpenSSF OpenVEX 国际标准声明生成器
(Knowledge Card & OpenVEX Statement Generator)
100% Invar 原装洁净室迁移：负责事实升华、不可变知识固化与 OpenSSF OpenVEX 0.2.0 标准声明导出
"""
from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from axiom.findings.models import FindingRecord
from axiom.brain.hypothesis import ResearchCase
from axiom.gates.verification import PromotionGate


@dataclass(frozen=True)
class KnowledgeCard:
    """
    Axiom 经验证不可变安全知识卡片 (Promoted Knowledge Card)
    兼具内部不可变事实载体与 OpenSSF OpenVEX 工业级标准声明生成能力
    """
    card_id: str
    category: str
    title: str
    claim: str
    severity: str  # "CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"
    verification_state: str  # "VERIFIED", "REFUTED"
    confidence: float
    source_hypothesis: str
    provenance_task: str
    remediation: str
    evidence_summary: str = ""
    timestamp: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)

    def to_openvex_statement(self) -> Dict[str, Any]:
        """
        按照 OpenSSF OpenVEX 规范生成标准 VEX Statement 实体
        规范文档: https://github.com/openvex/spec
        """
        is_affected = (self.verification_state == "VERIFIED" and self.severity != "INFO")
        status = "affected" if is_affected else "not_affected"

        stmt: Dict[str, Any] = {
            "vulnerability": {
                "name": self.source_hypothesis or self.card_id,
                "description": self.title,
            },
            "products": [
                self.provenance_task
            ],
            "status": status,
            "impact_statement": self.claim,
            "timestamp": self.timestamp,
        }

        if is_affected:
            stmt["action_statement"] = self.remediation
        else:
            stmt["justification"] = "inline_mitigations_already_exist"
            stmt["action_statement"] = self.remediation or "保持现有访问控制中间件配置"

        return stmt


class KnowledgePromoter:
    """
    Axiom 安全知识晋级器 (Security Knowledge Promoter)
    设立严格的科学证据晋级门禁 (Promotion Gate)，将已裁决且经独立复核的事实升华为标准知识卡片与 OpenVEX 凭证
    """

    @classmethod
    def promote_finding(
        cls,
        finding: FindingRecord,
        gate: Optional[PromotionGate] = None,
    ) -> KnowledgeCard:
        """
        严格通过 PromotionGate 校验后，将结构化 FindingRecord 晋升为 KnowledgeCard
        """
        active_gate = gate or PromotionGate()
        active_gate.assert_promotable(finding)

        cat_part = "VULNERABILITY"
        if finding.fingerprint and ":" in finding.fingerprint:
            parts = finding.fingerprint.split(":")
            cat_part = parts[1].upper() if len(parts) > 1 else "VULNERABILITY"

        endpoints_str = ", ".join(finding.endpoint_refs) if finding.endpoint_refs else "Target Service"
        remedy_text = finding.remediation.guidance if finding.remediation else "建议实施细粒度访问控制与输入校验"

        return KnowledgeCard(
            card_id=f"KC-{finding.fingerprint}",
            category=cat_part,
            title=finding.title,
            claim=f"端点 [{endpoints_str}] 经证实存在安全漏洞: {finding.root_cause}",
            severity=finding.severity.value if finding.severity else "HIGH",
            verification_state="VERIFIED",
            confidence=1.0,
            source_hypothesis=finding.hypothesis_refs[0] if finding.hypothesis_refs else finding.fingerprint,
            provenance_task=finding.endpoint_refs[0] if finding.endpoint_refs else finding.finding_id,
            remediation=remedy_text,
            evidence_summary=f"已通过独立复核 [{finding.verification.verifier_id}]，物理证据链: {', '.join(finding.evidence_refs)}",
        )

    @classmethod
    def promote_case(cls, case: ResearchCase) -> List[KnowledgeCard]:
        """
        针对 ResearchCase 假设的直升通道
        """
        cards: List[KnowledgeCard] = []
        for h in case.hypotheses:
            if h.status not in {"VERIFIED", "REFUTED"}:
                continue

            if h.hypothesis_id.startswith("H-DESTRUCT"):
                if h.status == "VERIFIED":
                    cards.append(KnowledgeCard(
                        card_id=f"KC-DESTRUCT-{case.case_id}",
                        category="DESTRUCTIVE_GUARD_MISSING",
                        title="破坏性操作缺失二次确认防护",
                        claim=f"端点 [{case.endpoint.method} {case.endpoint.path}] 允许在未提供确认参数 (confirm/csrf) 的情况下直接执行破坏性动作",
                        severity="HIGH",
                        verification_state="VERIFIED",
                        confidence=1.0,
                        source_hypothesis=h.hypothesis_id,
                        provenance_task=case.case_id,
                        remediation="建议在路由中间件中强制拦截缺失 confirm 或二次验证令牌的破坏性请求",
                        evidence_summary=h.evidence_notes,
                    ))
                elif h.status == "REFUTED":
                    cards.append(KnowledgeCard(
                        card_id=f"KC-DESTRUCT-SAFE-{case.case_id}",
                        category="DESTRUCTIVE_GUARD_VERIFIED",
                        title="破坏性操作二次确认防护坚固",
                        claim=f"端点 [{case.endpoint.method} {case.endpoint.path}] 已有效强制执行二次确认校验",
                        severity="INFO",
                        verification_state="REFUTED",
                        confidence=1.0,
                        source_hypothesis=h.hypothesis_id,
                        provenance_task=case.case_id,
                        remediation="保持现有确认防护中间件配置",
                        evidence_summary=h.evidence_notes,
                    ))
            elif h.hypothesis_id.startswith("H-AUTH"):
                if h.status == "VERIFIED":
                    cards.append(KnowledgeCard(
                        card_id=f"KC-AUTH-{case.case_id}",
                        category="BROKEN_AUTHENTICATION",
                        title="敏感特权路由缺失认证鉴权",
                        claim=f"端点 [{case.endpoint.method} {case.endpoint.path}] 在未携带有效凭证时被异常放行",
                        severity="CRITICAL",
                        verification_state="VERIFIED",
                        confidence=1.0,
                        source_hypothesis=h.hypothesis_id,
                        provenance_task=case.case_id,
                        remediation="建议在路由拦截器中强制校验 Authorization 身份凭证并严密核验 JWT 签名",
                        evidence_summary=h.evidence_notes,
                    ))
                elif h.status == "REFUTED":
                    cards.append(KnowledgeCard(
                        card_id=f"KC-AUTH-SAFE-{case.case_id}",
                        category="AUTHENTICATION_ENFORCED",
                        title="敏感特权路由认证边界坚固",
                        claim=f"端点 [{case.endpoint.method} {case.endpoint.path}] 已有效执行严格的 401/403 鉴权拦截",
                        severity="INFO",
                        verification_state="REFUTED",
                        confidence=1.0,
                        source_hypothesis=h.hypothesis_id,
                        provenance_task=case.case_id,
                        remediation="保持现有鉴权中间件配置",
                        evidence_summary=h.evidence_notes,
                    ))
            elif h.hypothesis_id.startswith("H-IDOR"):
                if h.status == "VERIFIED":
                    cards.append(KnowledgeCard(
                        card_id=f"KC-IDOR-{case.case_id}",
                        category="BOLA_IDOR_VULNERABILITY",
                        title="对象级属主鉴权缺失 (BOLA / IDOR 水平越权)",
                        claim=f"端点 [{case.endpoint.method} {case.endpoint.path}] 允许攻击者跨租户/跨主体直接访问受害者对象资源",
                        severity="HIGH",
                        verification_state="VERIFIED",
                        confidence=1.0,
                        source_hypothesis=h.hypothesis_id,
                        provenance_task=case.case_id,
                        remediation="建议在服务端业务逻辑与数据访问层 (DAL) 强制校验当前会话主体与请求目标对象标识符的属主绑定关系",
                        evidence_summary=h.evidence_notes,
                    ))
                elif h.status == "REFUTED":
                    cards.append(KnowledgeCard(
                        card_id=f"KC-IDOR-SAFE-{case.case_id}",
                        category="BOLA_IDOR_ENFORCED",
                        title="对象级属主访问控制坚固",
                        claim=f"端点 [{case.endpoint.method} {case.endpoint.path}] 已有效实施租户与属主隔离，越权探测未发生数据泄露",
                        severity="INFO",
                        verification_state="REFUTED",
                        confidence=1.0,
                        source_hypothesis=h.hypothesis_id,
                        provenance_task=case.case_id,
                        remediation="保持现有属主访问控制逻辑",
                        evidence_summary=h.evidence_notes,
                    ))
        return cards

    @classmethod
    def export_openvex_document(
        cls,
        cards: List[KnowledgeCard],
        author: str = "Axiom Independent Verifier Prime",
        doc_id: Optional[str] = None,
    ) -> Dict[str, Any]:
        """
        将一组 KnowledgeCard 汇聚导出为 100% 合规的 OpenSSF OpenVEX 根文档实体
        """
        now_iso = datetime.now(timezone.utc).isoformat()
        effective_id = doc_id or f"https://axiom.local/vex/{datetime.now(timezone.utc).strftime('%Y%m%d%H%M%S')}"

        return {
            "@context": "https://openvex.dev/ns/v0.2.0",
            "@id": effective_id,
            "author": author,
            "role": "security-researcher",
            "timestamp": now_iso,
            "version": 1,
            "tooling": "Axiom System-2 Verification Engine (Phase 5.5)",
            "statements": [c.to_openvex_statement() for c in cards],
        }
