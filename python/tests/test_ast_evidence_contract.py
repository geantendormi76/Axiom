# -*- coding: utf-8 -*-
"""
Axiom EvidenceSet → AST 分析材料最小连接层契约测试

验证目标：
``recon/ast_evidence.py`` 将 Task31 ``EvidenceSet`` 物理存证最小化连接到
AST 前端接口提炼引擎，产出 ``NormalizedAstEvidence``。

覆盖契约（TDD 六项）：
- Case A：JS selection — 仅筛选前端 JS artifact，复用 katana 判定规则
- Case B：evidence_id lineage — view/AST evidence 的 evidence_id 与绑定链同构
- Case C：sha256 lineage — 物理存证哈希在链路中无损透传
- Case D：deterministic output — 同一输入重复组合产出完全一致
- Case E：empty input — 空 EvidenceSet 产出空 AST 分析材料（非异常）
- Case F：missing artifact fail-closed — JS artifact 物理文件缺失时一票否决

本文件为纯函数式离线契约测试，仅依赖真实临时文件与既有 compose 门面，
不引入 mock、LLM、RiskEngine 或新 gate。
"""

from __future__ import annotations

import hashlib
from pathlib import Path

import pytest

from axiom.recon.ast_evidence import (
    JavaScriptArtifactMissingError,
    JavaScriptArtifactView,
    NormalizedAstEvidence,
    compose_javascript_ast_evidence,
    select_javascript_artifacts,
)
from axiom.recon.download import DownloadManifest, DownloadRecord
from axiom.recon.evidence_set import EvidenceSet, compose_evidence_set

# 可被 JSEndpointExtractor 精确提炼的标准客户端调用片段。
JS_CODE = (
    "axios.get('/api/v1/users');\n"
    "axios.post('/api/v1/orders', { order_id: 1001, count: 2 });\n"
)
# 非 JS 前端资源（用于 selection 过滤验证）。
CSS_CODE = "body { color: red; }\n"

RUN_ID = "RUN-AST"
ATTEMPT_ID = 7


def _write_file(base: Path, name: str, code: str) -> Path:
    """在临时目录写入物理文件并返回其 Path。"""
    p = base / name
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(code, encoding="utf-8")
    return p


def _sha256_of(p: Path) -> str:
    """计算物理文件的真实 SHA256 存证（用于 lineage 校验）。"""
    return hashlib.sha256(p.read_bytes()).hexdigest()


def _record(
    url: str,
    file_path: Path,
    sha256: str,
    size_bytes: int | None = None,
) -> DownloadRecord:
    # size_bytes 惰性计算：物理文件缺失时（fail-closed 场景）退化为 0，
    # 避免在构造 record 阶段二次抛错，把文件存在性检查留给 selection 门面。
    if size_bytes is None:
        try:
            size_bytes = len(Path(file_path).read_bytes())
        except FileNotFoundError:
            size_bytes = 0
    return DownloadRecord(
        source_url=url,
        hostname=url.split("//")[1].split("/")[0],
        file_path=str(file_path),
        sha256=sha256,
        size_bytes=size_bytes,
        status="SUCCESS",
    )


def _mixed_manifest(base: Path) -> DownloadManifest:
    """构造含两份 JS 与一份非 JS 资源的 manifest。"""
    js_a = _write_file(base, "a.js", JS_CODE)
    js_b = _write_file(base, "b.mjs", JS_CODE)
    css_c = _write_file(base, "c.css", CSS_CODE)

    return DownloadManifest(
        target="example.com",
        records=[
            _record("https://a.example.com/a.js", js_a, _sha256_of(js_a)),
            _record("https://b.example.com/b.mjs", js_b, _sha256_of(js_b)),
            _record("https://c.example.com/c.css", css_c, _sha256_of(css_c)),
        ],
        total_requested=3,
        total_success=3,
    )


def _evidence_set(manifest: DownloadManifest) -> EvidenceSet:
    return compose_evidence_set(manifest, run_id=RUN_ID, attempt_id=ATTEMPT_ID)


# =====================================================================
# Case A：JS selection
# =====================================================================
def test_case_a_selects_only_javascript_artifacts() -> None:
    """【Case A】selection 必须仅返回 JS artifact，过滤非 JS 资源。"""
    es = _evidence_set(_mixed_manifest(Path(__file__).parent / ".tmp_sel_a"))

    views = select_javascript_artifacts(es)

    urls = {v.source_url for v in views}
    assert urls == {
        "https://a.example.com/a.js",
        "https://b.example.com/b.mjs",
    }
    # 输出为强类型 artifact 视图。
    assert all(isinstance(v, JavaScriptArtifactView) for v in views)


def test_case_a_js_selection_reuses_katana_rule() -> None:
    """【Case A 扩展】selection 判定必须与 katana 法定规则一致（不复制规则）。"""
    from axiom.recon.katana import KatanaNormalizer

    es = _evidence_set(_mixed_manifest(Path(__file__).parent / ".tmp_sel_b"))

    views = select_javascript_artifacts(es)

    for v in views:
        url_path = v.source_url.rsplit("/", 1)[-1]
        # 复用 katana 判定：结果必须与 KatanaNormalizer.is_js_asset 一致。
        assert KatanaNormalizer.is_js_asset(url_path) is True


def test_case_a_selection_is_deterministic_order() -> None:
    """【Case A 扩展】selection 输出顺序必须按 source_url 升序（确定性）。"""
    es = _evidence_set(_mixed_manifest(Path(__file__).parent / ".tmp_sel_c"))

    views = select_javascript_artifacts(es)

    urls = [v.source_url for v in views]
    assert urls == sorted(urls)


# =====================================================================
# Case B：evidence_id lineage
# =====================================================================
def test_case_b_evidence_id_lineage_through_selection() -> None:
    """【Case B】view 的 evidence_id 必须与 EvidenceSet 绑定链同构。"""
    es = _evidence_set(_mixed_manifest(Path(__file__).parent / ".tmp_lineage_a"))

    views = select_javascript_artifacts(es)

    for v in views:
        # evidence_id 第二段必须等于 run_id，第三段等于 attempt_id。
        parts = v.evidence_id.split(":")
        assert parts[0] == "ev"
        assert parts[1] == RUN_ID
        assert parts[2] == str(ATTEMPT_ID)
        # evidence_id 尾段必须来自 sha256[:32]（与 canonical binding 同构）。
        assert parts[3] == v.sha256[:32]


def test_case_b_ast_evidence_carries_same_evidence_id() -> None:
    """【Case B 扩展】NormalizedAstEvidence 的 evidence_id 必须与 view 一致。"""
    es = _evidence_set(_mixed_manifest(Path(__file__).parent / ".tmp_lineage_b"))

    views = select_javascript_artifacts(es)
    ast_evs = compose_javascript_ast_evidence(es)

    by_url_view = {v.source_url: v.evidence_id for v in views}
    for ae in ast_evs:
        assert ae.evidence_id == by_url_view[ae.source_url]


# =====================================================================
# Case C：sha256 lineage
# =====================================================================
def test_case_c_sha256_lineage_through_selection() -> None:
    """【Case C】view 的 sha256 必须与物理文件真实存证逐字节吻合。"""
    base = Path(__file__).parent / ".tmp_sha_a"
    js_a = _write_file(base, "a.js", JS_CODE)

    manifest = DownloadManifest(
        target="example.com",
        records=[_record("https://a.example.com/a.js", js_a, _sha256_of(js_a))],
        total_requested=1,
        total_success=1,
    )
    es = _evidence_set(manifest)

    (view,) = select_javascript_artifacts(es)

    assert view.sha256 == _sha256_of(js_a)
    # 与 EvidenceSet binding 的存证完全一致（无损透传）。
    binding = es.ordered_bindings[0]
    assert view.sha256 == binding.sha256


def test_case_c_sha256_lineage_in_ast_evidence() -> None:
    """【Case C 扩展】NormalizedAstEvidence 的 sha256 必须与存证一致。"""
    es = _evidence_set(_mixed_manifest(Path(__file__).parent / ".tmp_sha_b"))

    ast_evs = compose_javascript_ast_evidence(es)

    for ae in ast_evs:
        assert ae.sha256 != ""
        assert len(ae.sha256) == 64
        # AST evidence 的存证必须与对应 view 一致。
        view = next(v for v in select_javascript_artifacts(es) if v.source_url == ae.source_url)
        assert ae.sha256 == view.sha256


# =====================================================================
# Case D：deterministic output
# =====================================================================
def test_case_d_compose_is_deterministic() -> None:
    """【Case D】同一 EvidenceSet 重复组合，AST 材料必须完全一致。"""
    es = _evidence_set(_mixed_manifest(Path(__file__).parent / ".tmp_det_a"))

    first = compose_javascript_ast_evidence(es)
    second = compose_javascript_ast_evidence(es)

    assert first == second


def test_case_d_ast_evidence_shape_and_endpoints() -> None:
    """【Case D 扩展】每份 AST 材料必须为强类型视图且 endpoints 可提炼。"""
    es = _evidence_set(_mixed_manifest(Path(__file__).parent / ".tmp_det_b"))

    ast_evs = compose_javascript_ast_evidence(es)

    assert len(ast_evs) == 2
    for ae in ast_evs:
        assert isinstance(ae, NormalizedAstEvidence)
        # 至少提炼出 GET 与 POST 两条端点。
        methods = {ep["method"] for ep in ae.endpoints}
        assert "GET" in methods
        assert "POST" in methods
        # to_dict 无损序列化：endpoint_id 形如 METHOD:/path。
        assert all(":" in ep["endpoint_id"] for ep in ae.endpoints)


# =====================================================================
# Case E：empty input
# =====================================================================
def test_case_e_empty_evidence_set_yields_empty_ast_evidence() -> None:
    """【Case E】空 EvidenceSet 的 selection 与 compose 必须返回空列表（非异常）。"""
    es = EvidenceSet(run_id="RUN-EMPTY", attempt_id=1, target="empty.com")

    assert select_javascript_artifacts(es) == []
    assert compose_javascript_ast_evidence(es) == []


def test_case_e_non_javascript_only_yields_empty() -> None:
    """【Case E 扩展】仅含非 JS 资源的 EvidenceSet 必须产出空 AST 材料。"""
    base = Path(__file__).parent / ".tmp_det_c"
    css = _write_file(base, "only.css", CSS_CODE)

    manifest = DownloadManifest(
        target="example.com",
        records=[_record("https://x.example.com/only.css", css, _sha256_of(css))],
        total_requested=1,
        total_success=1,
    )
    es = _evidence_set(manifest)

    assert select_javascript_artifacts(es) == []
    assert compose_javascript_ast_evidence(es) == []


# =====================================================================
# Case F：missing artifact fail-closed
# =====================================================================
def test_case_f_missing_artifact_fails_closed() -> None:
    """【Case F】JS artifact 物理文件缺失时，selection 必须一票否决。"""
    manifest = DownloadManifest(
        target="fail.com",
        records=[
            _record(
                "https://ghost.example.com/ghost.js",
                Path("/nonexistent/does/not/exist.js"),
                "d4e5f60718293a4b5c6d7e8f90123456789abcdef0123456789abcdef0123456",
            ),
        ],
        total_requested=1,
        total_success=1,
    )
    es = _evidence_set(manifest)

    with pytest.raises(JavaScriptArtifactMissingError):
        select_javascript_artifacts(es)


def test_case_f_missing_artifact_blocks_compose() -> None:
    """【Case F 扩展】缺失物理文件时，compose 链路必须整体 fail-closed。"""
    manifest = DownloadManifest(
        target="fail.com",
        records=[
            _record(
                "https://ghost.example.com/ghost.js",
                Path("/nonexistent/does/not/exist.js"),
                "d4e5f60718293a4b5c6d7e8f90123456789abcdef0123456789abcdef0123456",
            ),
        ],
        total_requested=1,
        total_success=1,
    )
    es = _evidence_set(manifest)

    with pytest.raises(JavaScriptArtifactMissingError):
        compose_javascript_ast_evidence(es)


def test_case_f_missing_error_is_file_not_found() -> None:
    """【Case F 扩展】缺失异常必须可被 FileNotFoundError 捕获（兼容既有层级）。"""
    manifest = DownloadManifest(
        target="fail.com",
        records=[
            _record(
                "https://ghost.example.com/ghost.js",
                Path("/nonexistent/x.js"),
                "d4e5f60718293a4b5c6d7e8f90123456789abcdef0123456789abcdef0123456",
            ),
        ],
    )
    es = _evidence_set(manifest)

    with pytest.raises(FileNotFoundError):
        select_javascript_artifacts(es)
