# -*- coding: utf-8 -*-
"""
Axiom DownloadManifest → EvidenceSet 最小组合层契约测试

验证目标：
将 Recon 批处理下载的 ``DownloadManifest`` 组合为可裁决的 ``EvidenceSet``，
复用 Task30 artifact provenance binding（``bind_artifact_provenance`` /
``artifact_provenance_ref``），不引入新 Evidence Kernel、不修改
evidence/models.py、graph/、reporting/、verifier/。

覆盖契约（TDD 五项）：
- Case A：EvidenceSet 构造 — manifest + run context → 精确绑定视图
- Case B：deterministic ordering — 输入顺序无关，输出顺序稳定
- Case C：run isolation — 同一 artifact 跨 run/attempt evidence_id 隔离
- Case D：provenance completeness — 每条 record 均有完整可追溯 provenance
- Case E：fail closed — sha256 缺失时拒绝组合，绝不产出半截 EvidenceSet

本文件为纯函数式离线契约测试，不引入 mock、fake evidence graph 或新 gate。
"""

from __future__ import annotations

import pytest

from axiom.recon.download import DownloadManifest, DownloadRecord
from axiom.recon.evidence_binding import (
    PRIMARY_ARTIFACT_PROVENANCE,
)
from axiom.recon.evidence_set import (
    ArtifactEvidenceBinding,
    EvidenceSet,
    EvidenceSetCompositionError,
    compose_evidence_set,
)

# 64 位完整 SHA256 十六进制摘要（哨兵值）
FULL_SHA256_A = "a1b2c3d4e5f60718293a4b5c6d7e8f90" \
                "0123456789abcdef0123456789abcdef"
FULL_SHA256_B = "b2c3d4e5f60718293a4b5c6d7e8f9012" \
                "3456789abcdef0123456789abcdef012"
FULL_SHA256_C = "c3d4e5f60718293a4b5c6d7e8f901234" \
                "56789abcdef0123456789abcdef01234"
assert len(FULL_SHA256_A) == 64
assert len(FULL_SHA256_B) == 64
assert len(FULL_SHA256_C) == 64


def _record(url: str, sha256: str | None, status: str = "SUCCESS") -> DownloadRecord:
    """构造一份最小 DownloadRecord artifact。"""
    return DownloadRecord(
        source_url=url,
        hostname=url.split("//")[1].split("/")[0],
        file_path=f"/tmp/mirror/{url.split('//')[1].split('/')[0]}/{url.split('/')[-1]}",
        sha256=sha256 or "",  # type: ignore[arg-type]
        size_bytes=len(sha256 or ""),
        status=status,
    )


def _manifest_with_provenance() -> DownloadManifest:
    """构造一份三条均携带完整 SHA256 存证的 manifest。"""
    return DownloadManifest(
        target="example.com",
        records=[
            _record("https://a.example.com/1.js", FULL_SHA256_A),
            _record("https://b.example.com/2.js", FULL_SHA256_B),
            _record("https://c.example.com/3.js", FULL_SHA256_C),
        ],
        total_requested=3,
        total_success=3,
        total_skipped=0,
        total_failed=0,
    )


# =====================================================================
# Case A：EvidenceSet 构造
# =====================================================================
def test_case_a_compose_produces_evidence_set() -> None:
    """【Case A】compose_evidence_set 必须产出带 run context 的 EvidenceSet。"""
    manifest = _manifest_with_provenance()

    es = compose_evidence_set(manifest, run_id="RUN-A", attempt_id=1)

    assert isinstance(es, EvidenceSet)
    assert es.run_id == "RUN-A"
    assert es.attempt_id == 1
    assert es.target == "example.com"
    assert es.total == 3
    # 构造结果必须为 ArtifactEvidenceBinding 强类型视图
    assert all(isinstance(b, ArtifactEvidenceBinding) for b in es.bindings)


def test_case_a_binding_carries_canonical_evidence_id() -> None:
    """【Case A 扩展】每条 binding 的 evidence_id 必须等于 canonical 格式。"""
    manifest = _manifest_with_provenance()

    es = compose_evidence_set(manifest, run_id="RUN-A", attempt_id=1)

    (binding_a,) = [b for b in es.bindings if b.source_url.endswith("1.js")]
    assert binding_a.evidence_id == f"ev:RUN-A:1:{FULL_SHA256_A[:32]}"
    # provenance relation 复用 Task30 PRIMARY_ARTIFACT_PROVENANCE
    payload = _ref_payload(binding_a)
    assert payload["relation"] == PRIMARY_ARTIFACT_PROVENANCE


def test_case_a_manifest_without_provenance_is_bound_fresh() -> None:
    """【Case A 扩展】未绑定的 manifest 记录由组合层 fresh binding。"""
    manifest = DownloadManifest(
        target="fresh.com",
        records=[_record("https://x.example.com/f.js", FULL_SHA256_A)],
        total_requested=1,
        total_success=1,
    )

    es = compose_evidence_set(manifest, run_id="RUN-FRESH", attempt_id=5)

    binding = es.bindings[0]
    assert binding.evidence_id == f"ev:RUN-FRESH:5:{FULL_SHA256_A[:32]}"


# =====================================================================
# Case B：deterministic ordering
# =====================================================================
def test_case_b_order_independent_of_input_order() -> None:
    """【Case B】manifest 记录输入顺序不同，输出顺序必须一致。"""
    base = _manifest_with_provenance()

    reversed_records = list(reversed(base.records))
    manifest_reversed = DownloadManifest(
        target="example.com",
        records=reversed_records,
        total_requested=3,
        total_success=3,
    )

    es_forward = compose_evidence_set(base, run_id="RUN-B", attempt_id=1)
    es_reverse = compose_evidence_set(manifest_reversed, run_id="RUN-B", attempt_id=1)

    assert [b.evidence_id for b in es_forward.bindings] == [
        b.evidence_id for b in es_reverse.bindings
    ]


def test_case_b_bindings_are_sorted_by_source_url_then_evidence_id() -> None:
    """【Case B 扩展】ordered_bindings 必须按 source_url 再 evidence_id 升序。"""
    manifest = _manifest_with_provenance()

    es = compose_evidence_set(manifest, run_id="RUN-B", attempt_id=1)

    ordered = es.ordered_bindings
    keys = [(b.source_url, b.evidence_id) for b in ordered]
    assert keys == sorted(keys)


def test_case_b_deterministic_across_repeated_composition() -> None:
    """【Case B 扩展】同一 manifest 重复组合，结果必须稳定一致。"""
    manifest = _manifest_with_provenance()

    first = compose_evidence_set(manifest, run_id="RUN-B", attempt_id=1)
    second = compose_evidence_set(manifest, run_id="RUN-B", attempt_id=1)

    assert first.ordered_bindings == second.ordered_bindings


# =====================================================================
# Case C：run isolation
# =====================================================================
def test_case_c_cross_run_isolation() -> None:
    """【Case C】同一 artifact，不同 run 的 evidence_id 必须不同。"""
    manifest = _manifest_with_provenance()

    es_a = compose_evidence_set(manifest, run_id="RUN-A", attempt_id=1)
    es_b = compose_evidence_set(manifest, run_id="RUN-B", attempt_id=1)

    id_a = _binding_by_url(es_a, "1.js").evidence_id
    id_b = _binding_by_url(es_b, "1.js").evidence_id

    assert id_a == f"ev:RUN-A:1:{FULL_SHA256_A[:32]}"
    assert id_b == f"ev:RUN-B:1:{FULL_SHA256_A[:32]}"
    assert id_a != id_b


def test_case_c_attempt_level_isolation() -> None:
    """【Case C 扩展】同一 run，不同 attempt 也应隔离。"""
    manifest = _manifest_with_provenance()

    es_1 = compose_evidence_set(manifest, run_id="RUN-A", attempt_id=1)
    es_2 = compose_evidence_set(manifest, run_id="RUN-A", attempt_id=2)

    id_1 = _binding_by_url(es_1, "1.js").evidence_id
    id_2 = _binding_by_url(es_2, "1.js").evidence_id

    assert id_1 == f"ev:RUN-A:1:{FULL_SHA256_A[:32]}"
    assert id_2 == f"ev:RUN-A:2:{FULL_SHA256_A[:32]}"
    assert id_1 != id_2


def test_case_c_evidence_set_is_tied_to_run_context() -> None:
    """【Case C 扩展】EvidenceSet 的 run context 必须反映其绑定来源。"""
    manifest = _manifest_with_provenance()

    es = compose_evidence_set(manifest, run_id="RUN-C", attempt_id=3)

    assert es.run_id == "RUN-C"
    assert es.attempt_id == 3
    # 任一 binding 的 evidence_id 第二段必须等于 run_id
    for b in es.bindings:
        assert b.evidence_id.split(":")[1] == "RUN-C"


# =====================================================================
# Case D：provenance completeness
# =====================================================================
def test_case_d_provenance_completeness() -> None:
    """【Case D】每条 binding 必须携带完整 provenance（evidence_id/sha256/ref）。"""
    manifest = _manifest_with_provenance()

    es = compose_evidence_set(manifest, run_id="RUN-D", attempt_id=1)

    for b in es.bindings:
        assert b.evidence_id != ""
        assert b.sha256 != ""
        assert len(b.sha256) == 64
        assert b.source_url != ""
        payload = _ref_payload(b)
        # ref 底账必须表达 PRIMARY_ARTIFACT_PROVENANCE 且哈希吻合
        assert payload["relation"] == PRIMARY_ARTIFACT_PROVENANCE
        assert payload["expected_content_hash"] == b.sha256


def test_case_d_binding_count_matches_records() -> None:
    """【Case D 扩展】binding 数量必须等于 manifest 记录数量（无静默丢弃）。"""
    manifest = _manifest_with_provenance()

    es = compose_evidence_set(manifest, run_id="RUN-D", attempt_id=1)

    assert len(es.bindings) == len(manifest.records)
    assert es.total == len(manifest.records)


def test_case_d_all_manifest_urls_covered() -> None:
    """【Case D 扩展】manifest 中每条 URL 必须在 EvidenceSet 中有对应 binding。"""
    manifest = _manifest_with_provenance()

    es = compose_evidence_set(manifest, run_id="RUN-D", attempt_id=1)

    covered = {b.source_url for b in es.bindings}
    expected = {r.source_url for r in manifest.records}
    assert covered == expected


# =====================================================================
# Case E：fail closed
# =====================================================================
def test_case_e_fail_closed_on_missing_sha256() -> None:
    """【Case E】存在 sha256 缺失的 record 时，组合必须一票否决。"""
    manifest = DownloadManifest(
        target="fail.com",
        records=[
            _record("https://a.example.com/ok.js", FULL_SHA256_A),
            _record("https://b.example.com/empty.js", ""),  # FAILED 无存证
        ],
        total_requested=2,
        total_failed=1,
    )

    with pytest.raises(EvidenceSetCompositionError):
        compose_evidence_set(manifest, run_id="RUN-E", attempt_id=1)


def test_case_e_no_partial_evidence_set_on_failure() -> None:
    """【Case E 扩展】fail closed 时不得产出任何半截 EvidenceSet。"""
    manifest = DownloadManifest(
        target="fail.com",
        records=[
            _record("https://a.example.com/ok.js", FULL_SHA256_A),
            _record("https://b.example.com/empty.js", None),
        ],
    )

    with pytest.raises(EvidenceSetCompositionError):
        compose_evidence_set(manifest, run_id="RUN-E", attempt_id=1)


def test_case_e_empty_manifest_composes_empty_set() -> None:
    """【Case E 边界】空 manifest 应组合为空 EvidenceSet（非异常）。"""
    manifest = DownloadManifest(target="empty.com")

    es = compose_evidence_set(manifest, run_id="RUN-E", attempt_id=1)

    assert isinstance(es, EvidenceSet)
    assert es.bindings == []
    assert es.total == 0
    assert es.ordered_bindings == []


# =====================================================================
# 辅助函数
# =====================================================================
def _binding_by_url(es: EvidenceSet, suffix: str) -> ArtifactEvidenceBinding:
    for b in es.bindings:
        if b.source_url.endswith(suffix):
            return b
    raise AssertionError(f"no binding for url suffix {suffix!r}")


def _ref_payload(binding: ArtifactEvidenceBinding) -> dict:
    import json

    return json.loads(binding.evidence_ref)
