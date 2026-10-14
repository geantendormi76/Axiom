# -*- coding: utf-8 -*-
"""
Axiom Recon Artifact → Evidence Identity Binding Contract 测试

验证目标：
将 Recon 产生的 DownloadRecord artifact 通过其物理 SHA256 存证，
绑定到与 EvidenceRecord canonical identity 同构的证据身份链：

    evidence_id = f"ev:{run_id}:{attempt_id}:{sha256[:32]}"

覆盖契约：
- Case A：artifact sha256 + run_id + attempt_id → 精确格式校验
- Case B：同一 artifact 相同参数重复 binding → 结果稳定一致（确定性）
- Case C：跨 run 隔离 → 相同 sha256 在不同 run 下 evidence_id 不相同
- Case D：缺少 sha256（None / ""）→ Fail-Closed 异常，绝不放行空 evidence_id

本文件为纯函数式离线契约测试，不引入 mock、fake evidence graph 或新 gate。
"""

from __future__ import annotations

import pytest

from axiom.evidence.models import EvidenceAdmissibility, EvidenceRef
from axiom.recon.download import DownloadRecord
from axiom.recon.evidence_binding import (
    ArtifactProvenanceBindingError,
    PRIMARY_ARTIFACT_PROVENANCE,
    artifact_provenance_ref,
    bind_artifact_provenance,
)

# 64 位完整 SHA256 十六进制摘要（哨兵值）
FULL_SHA256 = "a1b2c3d4e5f60718293a4b5c6d7e8f90" \
             "0123456789abcdef0123456789abcdef"
assert len(FULL_SHA256) == 64


def _make_record(sha256: str | None) -> DownloadRecord:
    """构造一份最小 DownloadRecord artifact。"""
    return DownloadRecord(
        source_url="https://api.example.com/bundle.js",
        hostname="api.example.com",
        file_path="/tmp/mirror/api.example.com/bundle.js",
        sha256=sha256,  # type: ignore[arg-type]  # 故意注入 None 以覆盖 Fail-Closed
        size_bytes=len(FULL_SHA256),
        status="SUCCESS",
    )


# =====================================================================
# Case A：artifact sha256 + run_id + attempt_id → 精确 canonical 格式
# =====================================================================
def test_case_a_evidence_id_canonical_format() -> None:
    """【Case A】evidence_id 必须严格等于 ev:{run}:{attempt}:{sha256[:32]}。"""
    record = _make_record(FULL_SHA256)

    evidence_id = bind_artifact_provenance(record, "RUN-A", 1)

    expected = f"ev:RUN-A:1:{FULL_SHA256[:32]}"
    assert evidence_id == expected
    # canonical 结构前缀校验
    parts = evidence_id.split(":")
    assert parts[0] == "ev"
    assert parts[1] == "RUN-A"
    assert parts[2] == "1"
    assert parts[3] == FULL_SHA256[:32]


# =====================================================================
# Case B：同一 artifact 相同参数重复 binding → 稳定一致（确定性）
# =====================================================================
def test_case_b_stable_across_repeated_binding() -> None:
    """【Case B】相同 sha256/run_id/attempt_id 重复 binding，结果必须稳定一致。"""
    record1 = _make_record(FULL_SHA256)
    record2 = _make_record(FULL_SHA256)

    first = bind_artifact_provenance(record1, "RUN-B", 7)
    second = bind_artifact_provenance(record2, "RUN-B", 7)

    assert first == second
    assert first == f"ev:RUN-B:7:{FULL_SHA256[:32]}"


# =====================================================================
# Case C：跨 run 隔离 → 相同 sha256 在不同 run 下 evidence_id 不相同
# =====================================================================
def test_case_c_cross_run_isolation() -> None:
    """【Case C】相同 sha256，run=A 与 run=B 的 evidence_id 必须不同。"""
    record = _make_record(FULL_SHA256)

    ev_a = bind_artifact_provenance(record, "RUN-A", 1)
    ev_b = bind_artifact_provenance(record, "RUN-B", 1)

    assert ev_a != ev_b
    assert ev_a == f"ev:RUN-A:1:{FULL_SHA256[:32]}"
    assert ev_b == f"ev:RUN-B:1:{FULL_SHA256[:32]}"


def test_case_c_attempt_level_isolation() -> None:
    """【Case C 扩展】同一 run，attempt 不同也应隔离。"""
    record = _make_record(FULL_SHA256)

    attempt_1 = bind_artifact_provenance(record, "RUN-A", 1)
    attempt_2 = bind_artifact_provenance(record, "RUN-A", 2)

    assert attempt_1 != attempt_2


# =====================================================================
# Case D：缺少 sha256 → Fail-Closed 异常，绝不放行空 evidence_id
# =====================================================================
@pytest.mark.parametrize("missing_sha", [None, ""])
def test_case_d_fail_closed_on_missing_sha256(missing_sha: str | None) -> None:
    """【Case D】sha256 为 None 或 "" 时必须抛出异常，禁止 evidence_id=""。"""
    record = _make_record(missing_sha)

    with pytest.raises(ArtifactProvenanceBindingError):
        bind_artifact_provenance(record, "RUN-D", 1)


def test_case_d_download_record_bind_method_fail_closed() -> None:
    """【Case D 扩展】DownloadRecord.bind_evidence_identity 同样 Fail-Closed。"""
    record = _make_record(None)

    with pytest.raises(ArtifactProvenanceBindingError):
        record.bind_evidence_identity("RUN-D", 1)


def test_evidence_id_never_empty_when_sha_present() -> None:
    """【Fail-Closed 二次防御】存在 sha256 时 evidence_id 绝不为空。"""
    record = _make_record(FULL_SHA256)

    evidence_id = bind_artifact_provenance(record, "RUN-E", 1)

    assert evidence_id != ""
    assert evidence_id.startswith("ev:RUN-E:1:")


# =====================================================================
# EvidenceRef 契约：PRIMARY_ARTIFACT_PROVENANCE 表达 + 类型兼容
# =====================================================================
def test_ref_expressions_primary_artifact_provenance() -> None:
    """【Step 3】派生的 EvidenceRef 必须表达 PRIMARY_ARTIFACT_PROVENANCE。"""
    record = _make_record(FULL_SHA256)

    ref = artifact_provenance_ref(record, "RUN-F", 1)

    assert isinstance(ref, EvidenceRef)
    assert ref.relation == PRIMARY_ARTIFACT_PROVENANCE
    assert ref.evidence_id == f"ev:RUN-F:1:{FULL_SHA256[:32]}"
    # artifact provenance 即物理存证本身
    assert ref.expected_content_hash == FULL_SHA256
    # artifact 直接隶属于当前 Run
    assert ref.admissibility == EvidenceAdmissibility.CURRENT_RUN_ONLY
    # 保持现有 EvidenceRef 接口兼容
    assert ref.is_current_run("RUN-F") is True


def test_ref_fail_closed_on_missing_sha256() -> None:
    """【Step 3 扩展】sha256 缺失时派生 EvidenceRef 同样 Fail-Closed。"""
    record = _make_record("")

    with pytest.raises(ArtifactProvenanceBindingError):
        artifact_provenance_ref(record, "RUN-F", 1)


def test_download_record_bind_evidence_identity_mutates_only_copy() -> None:
    """【冻结语义】bind_evidence_identity 返回新实例，不原地变异冻结数据类。"""
    record = _make_record(FULL_SHA256)
    assert record.evidence_id == ""

    bound = record.bind_evidence_identity("RUN-G", 3)

    # 原实例不变（frozen）
    assert record.evidence_id == ""
    # 新实例绑定成功
    assert bound.evidence_id == f"ev:RUN-G:3:{FULL_SHA256[:32]}"
    assert bound is not record
    # evidence_ref 底账为 PRIMARY_ARTIFACT_PROVENANCE 序列化形式
    import json

    ref_payload = json.loads(bound.evidence_ref)
    assert ref_payload["relation"] == PRIMARY_ARTIFACT_PROVENANCE
    assert ref_payload["evidence_id"] == bound.evidence_id


def test_recon_package_exports_binding_contract() -> None:
    """【可发现性】binding 契约应从 axiom.recon 门面导出。"""
    from axiom.recon import (  # noqa: F401
        PRIMARY_ARTIFACT_PROVENANCE,
        artifact_provenance_ref,
        bind_artifact_provenance,
    )

    assert PRIMARY_ARTIFACT_PROVENANCE == "PRIMARY_ARTIFACT_PROVENANCE"
