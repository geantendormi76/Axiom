# -*- coding: utf-8 -*-
"""
Axiom EvidenceSet → AST 分析材料最小连接层 (Minimal AST Evidence Link)

职责：
将 Task31 组合而成的 ``EvidenceSet`` 物理存证，最小化地连接到 Task32 AST
前端接口提炼引擎（``JSEndpointExtractor``），产出可进入后续图构建 / 裁决的
AST 分析材料。

链路（单一数据流，不引入网络、不落盘、不构建证据图）：

    EvidenceSet
        -> select_javascript_artifacts()   JS 资产选择（复用 katana 判定规则）
        -> JSEndpointExtractor.parse_file() 本地物理 JS 文件接口提炼
        -> EndpointIR.to_dict()             无损序列化（排除运行时 call_contexts）
        -> NormalizedAstEvidence            强类型 AST 分析材料视图

设计约束（Task32 RoE）：
    - 不继续扩大审计；不设计新 Evidence Kernel；
    - JS 资产判断 100% 复用 ``axiom.recon.katana.KatanaNormalizer.is_js_asset``，
      不复制扩展名 / MIME 规则；
    - 复用 ``JSEndpointExtractor.parse_file`` 与 ``EndpointIR.to_dict``，
      不复制其实现；
    - 不修改 ``evidence/models.py``、graph/、verifier/、finding/、
      reporting/、submission/；
    - 不引入 RiskEngine / ResearchTask / LLM / NeuralTriage。

Fail-Closed 铁律：
    - JS artifact 的 ``file_path`` 在物理文件系统不存在时，一票否决并抛出
      ``JavaScriptArtifactMissingError``，绝不产出半截 AST 分析材料。
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional
from urllib.parse import urlsplit

from axiom.ast.extractor import JSEndpointExtractor
from axiom.ast.models import EndpointIR
from axiom.findings.models import (
    Candidate,
    CandidateConsolidator,
    CandidateFingerprint,
    CanonicalFactors,
)
from axiom.recon.evidence_set import EvidenceSet
from axiom.recon.katana import KatanaNormalizer
from axiom.recon.risk_engine import RiskEngine

# 状态改变型 HTTP 动词集合（与 RiskEngine 破坏力加权语义对齐）。
STATE_CHANGING_METHODS = {"DELETE", "POST", "PUT", "PATCH"}


class JavaScriptArtifactMissingError(FileNotFoundError):
    """
    当被选中的 JS artifact 的物理 ``file_path`` 在文件系统不存在时 Fail-Closed 抛出。

    继承 ``FileNotFoundError`` 以兼容既有文件缺失异常处理层级。
    """


@dataclass(frozen=True)
class JavaScriptArtifactView:
    """单份 JS artifact 的强类型存证视图（JS 选择层输出单元）。

    仅携带进入 AST 链路所必需的身份与物理存证字段，不携带运行时上下文。
    """
    evidence_id: str
    source_url: str
    file_path: str
    sha256: str


@dataclass(frozen=True)
class NormalizedAstEvidence:
    """单份 JS artifact 经 AST 提炼后的强类型分析材料视图。

    ``endpoints`` 为 ``EndpointIR.to_dict()`` 的有序列表，可直接喂给
    后续图构建 / 裁决管线。
    """
    evidence_id: str
    source_url: str
    file_path: str
    sha256: str
    endpoints: List[dict] = field(default_factory=list)


# =====================================================================
# AST 分析材料 → 候选漏洞装配（Task 33）
# =====================================================================
# 职责：
#     消费 ``NormalizedAstEvidence.endpoints``，复用既有 ``RiskEngine``
#     确定性规则语义与 ``findings.models`` 的指纹 / 去重契约，把 AST
#     提炼出的真实端点装配为处于 ``PROPOSED`` 状态的候选漏洞实体，
#     并可经 ``Candidate.to_finding_record()`` 收敛为
#     ``NEEDS_VALIDATION`` 发现记录。
#
# 设计约束（Task 33 RoE）：
#     - 不新增规则引擎 / 模型运行时 / 验证与晋级边界；
#     - 只有当既有规则信号支持且能形成合法 ``CanonicalFactors`` 时，
#       才产生候选；绝不因 AST 解析成功而凭空构造漏洞；
#     - 来源 ``evidence_id`` 与完整 64 位 ``sha256`` 全程透传进
#       ``Candidate.evidence_refs``，保证可追溯至原始 JS artifact；
#     - 候选状态恒为 ``PROPOSED``，模型信号仅作辅助研究信号，
#       不得直接晋级为已确认漏洞。


def _sanitize_component(path: str) -> str:
    """将端点路径收敛为规范化的 sink 组件标识（确定性、源自真实路径）。

    例：``/api/v1/orders/cancel`` -> ``api_v1_orders_cancel``。
    """
    cleaned = re.sub(r"[^a-z0-9]+", "_", str(path or "").lower().strip("/")).strip("_")
    return cleaned or "root"


def _endpoint_to_ir(endpoint: Any) -> Optional[EndpointIR]:
    """把 AST 提炼出的端点字典收敛为 ``EndpointIR``；非法输入返回 None。

    Fail-Closed：缺失 ``method`` / ``path`` 的端点无法形成合法
    ``CanonicalFactors``，直接丢弃（不伪造）。
    """
    if not isinstance(endpoint, dict):
        return None
    method = endpoint.get("method")
    path = endpoint.get("path")
    if not method or not path:
        return None
    try:
        return EndpointIR.from_dict(endpoint)
    except (TypeError, ValueError, KeyError):
        return None


def _endpoint_attack_class(
    evaluated: EndpointIR,
) -> Optional[CanonicalFactors]:
    """把经 ``RiskEngine`` 评分后的端点映射为规范根因因子。

    复用 ``RiskEngine`` 确定性规则语义（不复制关键词表）：
        - ``idor-suspect``      -> IDOR/BOLA（对象级访问控制缺失）
        - ``destructive`` + 状态变更 -> 未授权状态篡改
        - ``admin`` / ``sensitive-route`` -> 权限边界检查缺失
    无上述任一信号时返回 None（普通端点，不伪造候选）。
    """
    tags = set(evaluated.tags)
    method = evaluated.method.upper()
    sink_component = _sanitize_component(evaluated.path)

    if "idor-suspect" in tags:
        return CanonicalFactors(
            attack_class="authorization",
            boundary="object_access_control",
            sink_component=sink_component,
            missing_control="missing_owner_or_tenant_check",
        )

    if method in STATE_CHANGING_METHODS and "destructive" in tags:
        return CanonicalFactors(
            attack_class="unauthorized_state_mutation",
            boundary="state_change_boundary",
            sink_component=sink_component,
            missing_control="missing_confirmation_or_authorization",
        )

    if "admin" in tags or "sensitive-route" in tags:
        return CanonicalFactors(
            attack_class="authorization",
            boundary="privilege_boundary",
            sink_component=sink_component,
            missing_control="missing_privilege_check",
        )

    return None


def _candidate_title(
    factors: CanonicalFactors,
    endpoint_id: str,
) -> tuple[str, str, str]:
    """依据攻击类别返回 (title, description, claimed_root_cause)。

    全部字段由规则信号与真实端点标识推导，不编造缺失的漏洞属性。
    """
    if factors.attack_class == "authorization" and factors.boundary == "object_access_control":
        return (
            f"IDOR/BOLA on {endpoint_id}",
            f"Object-level authorization broken on {endpoint_id}; "
            f"identifier parameters reach a stateful sink without owner/tenant scoping.",
            "Missing owner or tenant check on object access",
        )
    if factors.attack_class == "unauthorized_state_mutation":
        return (
            f"Unauthorized State Mutation on {endpoint_id}",
            f"State-changing mutation on {endpoint_id} lacks confirmation or authorization at the sink.",
            "Missing confirmation or authorization before state-changing mutation",
        )
    # admin / sensitive-route -> privilege boundary
    return (
        f"Authorization Bypass on {endpoint_id}",
        f"Sensitive route {endpoint_id} is reachable without a privilege check.",
        "Missing privilege check on sensitive route",
    )


def _apply_neural_signal(
    endpoint: EndpointIR,
    neural_engine: Optional[Any],
    source_path: Optional[str],
) -> Dict[str, Any]:
    """若注入的神经推演引擎可通过既有接口接入本端点输入，返回辅助信号。

    仅作为辅助研究信号写入候选 metadata；不改变候选状态、不发明阈值、
    不升级为已确认漏洞。引擎缺失或推理失败时安全退化为空字典。
    """
    if neural_engine is None:
        return {}
    predict = getattr(neural_engine, "predict_endpoint", None)
    if not callable(predict):
        return {}
    try:
        source_root = Path(source_path).parent if source_path else None
        prediction = predict(
            endpoint,
            host="api.target.local",
            source_root=source_root,
        )
    except Exception:
        return {}
    to_dict = getattr(prediction, "to_dict", None)
    if callable(to_dict):
        try:
            return {"neural_prediction": to_dict()}
        except Exception:
            return {}
    return {}


def candidates_from_ast_evidence(
    ae: NormalizedAstEvidence,
    *,
    risk_engine: Optional[type] = None,
    neural_engine: Optional[Any] = None,
) -> List[Candidate]:
    """把单份 ``NormalizedAstEvidence`` 装配为 PROPOSED 候选漏洞列表。

    链路：
        endpoints -> EndpointIR.from_dict -> RiskEngine.evaluate
        -> CanonicalFactors / CandidateFingerprint -> Candidate(PROPOSED)
        -> CandidateConsolidator 去重

    铁律：
        - 空 endpoints 返回空列表；
        - 只有规则信号支持且能形成合法 CanonicalFactors 的端点才产生候选；
        - evidence_refs 透传来源 evidence_id 与完整 sha256；
        - endpoint_refs 指向真实 endpoint.endpoint_id；
        - 候选状态恒为 PROPOSED，不产生未经验证的晋级；
        - 确定性：同一输入重复运行产出稳定 fingerprint。
    """
    if not ae.endpoints:
        return []

    engine = risk_engine or RiskEngine
    candidates: List[Candidate] = []

    # 来源血缘（Fail-Closed 透传，不丢失）。
    evidence_refs = [ref for ref in (ae.evidence_id, ae.sha256) if ref]

    for endpoint_dict in ae.endpoints:
        endpoint = _endpoint_to_ir(endpoint_dict)
        if endpoint is None:
            continue

        evaluated = engine.evaluate(endpoint)
        factors = _endpoint_attack_class(evaluated)
        if factors is None:
            # 无规则信号：不伪造候选。
            continue

        fingerprint = CandidateFingerprint.from_factors(factors)
        title, description, claimed_root_cause = _candidate_title(
            factors, evaluated.endpoint_id
        )

        metadata: Dict[str, Any] = {"attack_class": factors.attack_class}
        metadata.update(
            _apply_neural_signal(evaluated, neural_engine, ae.file_path)
        )

        candidates.append(
            Candidate(
                fingerprint=fingerprint,
                title=title,
                description=description,
                claimed_root_cause=claimed_root_cause,
                endpoint_refs=[evaluated.endpoint_id],
                evidence_refs=list(evidence_refs),
                metadata=metadata,
            )
        )

    return CandidateConsolidator.consolidate(candidates)


def select_javascript_artifacts(evidence_set: EvidenceSet) -> List[JavaScriptArtifactView]:
    """从 ``EvidenceSet`` 中筛选出前端 JavaScript 物理 artifact（Fail-Closed）。

    铁律：
        - JS 判定复用 ``AssetRecord.is_js_asset``，不复制扩展名 / MIME 规则；
        - 确定性：按 ``evidence_set.ordered_bindings`` 顺序遍历；
        - Fail-Closed：任一 JS artifact 的 ``file_path`` 在物理文件系统
          不存在时，立即抛出 ``JavaScriptArtifactMissingError``。
    """
    views: List[JavaScriptArtifactView] = []

    for binding in evidence_set.ordered_bindings:
        # 复用 katana 法定 JS 资产判定规则（基于 URL path + 可选 content_type）。
        url_path = urlsplit(binding.source_url).path
        if not KatanaNormalizer.is_js_asset(url_path):
            continue

        # Fail-Closed：JS artifact 的物理存证文件必须真实存在。
        file_path = Path(binding.file_path)
        if not file_path.is_file():
            raise JavaScriptArtifactMissingError(
                "AST evidence selection fail-closed: JS artifact "
                f"'{binding.source_url}' (evidence_id '{binding.evidence_id}') "
                f"has missing physical file '{binding.file_path}'; "
                f"cannot assemble AST evidence material."
            )

        views.append(
            JavaScriptArtifactView(
                evidence_id=binding.evidence_id,
                source_url=binding.source_url,
                file_path=binding.file_path,
                sha256=binding.sha256,
            )
        )

    return views


def compose_javascript_ast_evidence(
    evidence_set: EvidenceSet,
    extractor: Optional[JSEndpointExtractor] = None,
) -> List[NormalizedAstEvidence]:
    """将 ``EvidenceSet`` 组合为 AST 分析材料（EvidenceSet → NormalizedAstEvidence）。

    链路：
        JS 选择 -> JSEndpointExtractor.parse_file()
        -> EndpointIR.to_dict() -> NormalizedAstEvidence

    确定性：输出顺序与 ``evidence_set.ordered_bindings`` 一致；同一输入
    重复组合产出完全一致的结果。
    """
    active_extractor = extractor or JSEndpointExtractor()
    results: List[NormalizedAstEvidence] = []

    for view in select_javascript_artifacts(evidence_set):
        # 复用物理文件提炼门面（Fail-Closed 由底层 FileNotFoundError 承接）。
        endpoints = active_extractor.parse_file(view.file_path)
        endpoint_dicts = [ep.to_dict() for ep in endpoints]

        results.append(
            NormalizedAstEvidence(
                evidence_id=view.evidence_id,
                source_url=view.source_url,
                file_path=view.file_path,
                sha256=view.sha256,
                endpoints=endpoint_dicts,
            )
        )

    return results
