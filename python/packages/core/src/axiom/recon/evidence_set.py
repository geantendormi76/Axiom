# -*- coding: utf-8 -*-
"""
Axiom DownloadManifest → EvidenceSet 最小组合层 (Minimal Composition Layer)

职责：
将 Recon 批处理下载的 ``DownloadManifest`` 组合为可裁决的 ``EvidenceSet``。

设计约束（Task 31 RoE）：
    - 不继续扩大审计；
    - 不设计新 Evidence Kernel；
    - 复用 Task30 artifact provenance binding（``bind_artifact_provenance`` /
      ``artifact_provenance_ref``），不复制其实现、不修改 ``evidence/models.py``；
    - 不修改 EvidenceRecord / graph / reporting / verifier。

组合铁律：
    1. Construction — manifest + run context (run_id, attempt_id) → 精确绑定视图；
    2. Deterministic ordering — 输入顺序无关，输出按 (source_url, evidence_id) 升序；
    3. Run isolation — evidence_id 内嵌 run_id/attempt_id，同一 artifact 跨 run 隔离；
    4. Provenance completeness — 每条 record 恰好对应一条完整 provenance binding，
       严禁静默丢弃；
    5. Fail closed — 任何 record 的 sha256 缺失（``None`` / ``""``）时，
       一票否决并抛出 ``EvidenceSetCompositionError``，绝不产出半截 EvidenceSet。

本模块为纯组合门面，不引入网络、不落盘、不构建证据图。
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, List

from axiom.recon.evidence_binding import (
    ArtifactProvenanceBindingError,
    PRIMARY_ARTIFACT_PROVENANCE,
    artifact_provenance_ref,
    bind_artifact_provenance,
)

if TYPE_CHECKING:
    from axiom.recon.download import DownloadManifest, DownloadRecord


class EvidenceSetCompositionError(ValueError):
    """
    当 DownloadManifest 无法组合为完整 EvidenceSet 时 Fail-Closed 抛出。
    继承 ``ValueError`` 以兼容既有异常处理层级。
    """


@dataclass(frozen=True)
class ArtifactEvidenceBinding:
    """单份 artifact 的证据绑定强类型视图（Composition Layer 输出单元）。"""
    evidence_id: str
    source_url: str
    hostname: str
    file_path: str
    sha256: str
    size_bytes: int
    status: str
    relation: str  # PRIMARY_ARTIFACT_PROVENANCE
    admissibility: str  # CURRENT_RUN_ONLY
    evidence_ref: str  # EvidenceRef 序列化底账


@dataclass(frozen=True)
class EvidenceSet:
    """由 DownloadManifest 组合而成的证据集合（最小组合层产出实体）。"""
    run_id: str
    attempt_id: int
    target: str
    bindings: List[ArtifactEvidenceBinding] = field(default_factory=list)
    total: int = 0

    @property
    def ordered_bindings(self) -> List[ArtifactEvidenceBinding]:
        """确定性排序视图：按 (source_url, evidence_id) 升序。"""
        return sorted(
            self.bindings,
            key=lambda b: (b.source_url, b.evidence_id),
        )

    def to_dict(self) -> dict:
        return {
            "run_id": self.run_id,
            "attempt_id": self.attempt_id,
            "target": self.target,
            "total": self.total,
            "bindings": [
                {
                    "evidence_id": b.evidence_id,
                    "source_url": b.source_url,
                    "hostname": b.hostname,
                    "file_path": b.file_path,
                    "sha256": b.sha256,
                    "size_bytes": b.size_bytes,
                    "status": b.status,
                    "relation": b.relation,
                    "admissibility": b.admissibility,
                    "evidence_ref": b.evidence_ref,
                }
                for b in self.ordered_bindings
            ],
        }


def _bind_binding(
    record: "DownloadRecord",
    run_id: str,
    attempt_id: int,
) -> ArtifactEvidenceBinding:
    """将单份 DownloadRecord 绑定为 ArtifactEvidenceBinding（Fail-Closed）。"""
    # 复用 Task30 binding：sha256 缺失时由底层一票否决抛错，
    # 再由组合层统一升级为 EvidenceSetCompositionError（Fail-Closed 门面类型）。
    try:
        evidence_id = bind_artifact_provenance(record, run_id, attempt_id)
        ref = artifact_provenance_ref(record, run_id, attempt_id)
    except ArtifactProvenanceBindingError as exc:
        raise EvidenceSetCompositionError(
            f"EvidenceSet composition fail-closed: artifact '{record.source_url}' "
            f"has missing SHA256 provenance; cannot assemble evidence set."
        ) from exc

    return ArtifactEvidenceBinding(
        evidence_id=evidence_id,
        source_url=record.source_url,
        hostname=record.hostname,
        file_path=record.file_path,
        sha256=record.sha256,  # type: ignore[arg-type]  # 已由 bind 校验非空
        size_bytes=record.size_bytes,
        status=record.status,
        relation=PRIMARY_ARTIFACT_PROVENANCE,
        admissibility=ref.admissibility.value,
        evidence_ref=json.dumps(ref.to_dict(), ensure_ascii=False),
    )


def compose_evidence_set(
    manifest: "DownloadManifest",
    run_id: str,
    attempt_id: int,
) -> EvidenceSet:
    """将 DownloadManifest 组合为完整、确定、隔离的 EvidenceSet（Fail-Closed）。

    铁律：
        - provenance completeness：每条 record 恰好对应一条 binding；
        - fail closed：任何 record 的 sha256 缺失时，先全量校验再产出，
          绝不产生半截 EvidenceSet。
    """
    bindings: List[ArtifactEvidenceBinding] = []

    # 第一阶段：全量绑定（任何一条 sha256 缺失即抛错，不进入第二阶段）。
    for record in manifest.records:
        bindings.append(_bind_binding(record, run_id, attempt_id))

    # 第二阶段：provenance completeness 断言 — 严禁静默丢弃。
    if len(bindings) != len(manifest.records):
        raise EvidenceSetCompositionError(
            "EvidenceSet composition provenance incompleteness: "
            f"bound {len(bindings)} bindings from {len(manifest.records)} records."
        )

    # 第三阶段：确定性排序（输入顺序无关）。
    bindings.sort(key=lambda b: (b.source_url, b.evidence_id))

    return EvidenceSet(
        run_id=run_id,
        attempt_id=attempt_id,
        target=manifest.target,
        bindings=bindings,
        total=len(bindings),
    )
