# -*- coding: utf-8 -*-
"""
Axiom Recon Artifact → Evidence Identity Binding Contract (方案 A)

职责：
将 Recon 阶段产生的 ``DownloadRecord`` artifact，通过其物理 SHA256 存证，
绑定到与 ``EvidenceRecord`` canonical identity **同构**的证据身份链。

Canonical Identity 规则（复用现有 ``EvidenceRecord.__post_init__`` 约定，
不修改 ``evidence/models.py``、不复制其实现）：

    evidence_id = f"ev:{run_id}:{attempt_id}:{content_hash[:32]}"

本模块作为**纯函数式 binding 门面**，仅依赖 ``axiom.evidence.models.EvidenceRef``，
不引入对 ``DownloadRecord`` 的运行时导入（注解走 ``from __future__ import annotations``），
从而杜绝 ``download.py <-> evidence_binding.py`` 之间的循环导入。

Fail-Closed 铁律：
    当 artifact 的 ``sha256`` 为 ``None`` 或空串时，拒绝生成证据身份，
    绝不放行空 ``evidence_id=""`` 继续流转。
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Optional

from axiom.evidence.models import EvidenceAdmissibility, EvidenceRef

if TYPE_CHECKING:
    from axiom.recon.download import DownloadRecord

# 与 EvidenceRecord canonical builder 同构的 artifact provenance relation。
# 复用现有 EvidenceRef.relation 字符串约定，不改动 EvidenceRef 类型体系。
PRIMARY_ARTIFACT_PROVENANCE = "PRIMARY_ARTIFACT_PROVENANCE"


class ArtifactProvenanceBindingError(ValueError):
    """
    当 artifact 缺少密码学存证 (``sha256``) 时 Fail-Closed 抛出。
    继承 ``ValueError`` 以兼容既有异常处理层级。
    """


def bind_artifact_provenance(
    record: "DownloadRecord",
    run_id: str,
    attempt_id: int,
) -> str:
    """将 ``DownloadRecord`` 的物理 SHA256 存证绑定到 Evidence Identity。

    输入：
        record: DownloadRecord (artifact provenance)
        run_id: 执行轮次 ID
        attempt_id: 尝试序号

    输出：
        evidence_id = f"ev:{run_id}:{attempt_id}:{record.sha256[:32]}"

    Fail-Closed：
        ``record.sha256`` 为 ``None`` 或 ``""`` 时抛出
        ``ArtifactProvenanceBindingError``，绝不返回空串。
    """
    sha = record.sha256
    if sha is None or sha == "":
        raise ArtifactProvenanceBindingError(
            "Artifact provenance binding fail-closed: "
            f"DownloadRecord for '{record.source_url}' has missing SHA256 "
            f"(sha256={sha!r}); cannot generate evidence identity."
        )

    evidence_id = f"ev:{run_id}:{attempt_id}:{sha[:32]}"

    # 二次防御：即便上游传入异常短的非空 sha，也绝不允许空 evidence_id 流转。
    if not evidence_id:
        raise ArtifactProvenanceBindingError(
            "Artifact provenance binding fail-closed: generated empty evidence_id."
        )

    return evidence_id


def artifact_provenance_ref(
    record: "DownloadRecord",
    run_id: str,
    attempt_id: int,
) -> EvidenceRef:
    """从 ``DownloadRecord`` 派生 ``PRIMARY_ARTIFACT_PROVENANCE`` 类型的 EvidenceRef。

    保持现有 ``EvidenceRef`` 类型体系兼容：
        - relation = PRIMARY_ARTIFACT_PROVENANCE
        - admissibility = CURRENT_RUN_ONLY（artifact 直接隶属于当前 Run）
        - expected_content_hash = record.sha256（artifact 物理存证）
    """
    evidence_id = bind_artifact_provenance(record, run_id, attempt_id)

    return EvidenceRef(
        evidence_id=evidence_id,
        relation=PRIMARY_ARTIFACT_PROVENANCE,
        admissibility=EvidenceAdmissibility.CURRENT_RUN_ONLY,
        expected_content_hash=record.sha256,
        contract_version="1.0.0",
    )
