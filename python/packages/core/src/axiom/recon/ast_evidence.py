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

from dataclasses import dataclass, field
from pathlib import Path
from typing import List, Optional
from urllib.parse import urlsplit

from axiom.ast.extractor import JSEndpointExtractor
from axiom.recon.evidence_set import EvidenceSet
from axiom.recon.katana import KatanaNormalizer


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
