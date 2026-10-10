# -*- coding: utf-8 -*-
"""
Axiom 前端 JavaScript 物理下载与存证引擎契约测试
基于统一传输层门面 (HttpTransport) 的确定性离线验证：
1. 防碰撞文件名生成与扩展名保持；
2. 子域物理分仓拓扑映射；
3. 原子写入与物证单一来源 (resp.content_hash) 一致性；
4. 物证血统因果断言：sha256 直接继承，严禁重新计算；
5. 幂等性：第二次调用自动判定为 SKIPPED；
6. 作用域越界拦截 (Out of Scope Blocking，异常一票否决冒泡)；
7. 异常状态码 (404/500) 优雅降级不中断批处理；
8. 批处理并发：每个请求 100% 穿透统一工具网关，零裸请求。

生产代码已彻底根除 httpx 裸客户端，所有发包统一经 HttpTransport (底层即 Tool Gateway)。
本文件通过 _FakeHttpTransport 测试桩隔离真实 curl 子进程，实现 100% 离线确定性。
"""

import threading
from pathlib import Path
from unittest import mock

import httpx
import pytest

from axiom.recon.download import (
    JavaScriptDownloader,
    safe_filename,
    destination_path,
    compute_sha256,
)
# 注意导入顺序：必须先导入 axiom.brain.scope，
# 以规避 axiom.tools <-> axiom.brain 之间的循环导入 (circular import)。
from axiom.brain.scope import (
    ResearchScope,
    RoEEnforcementGate,
    OutOfScopeError,
    RoEBoundaryViolationError,
)
from axiom.tools.contracts import (
    ToolRequest,
    ToolType,
    HttpSendSpec,
    ToolExecutionPolicy,
)
from axiom.tools.curl_adapter import CurlToolAdapter
from axiom.tools.transport import TransportResponse


# =====================================================================
# 测试桩 (Test Stubs)：隔离真实 curl 子进程发包
# =====================================================================
class _FakeHttpTransport:
    """
    确定性 HttpTransport 测试桩
    精确模拟 axiom.tools.transport.HttpTransport.request 的调用契约，
    记录每一次穿透门板的请求，并返回由 handler 构造的 TransportResponse。
    """

    def __init__(self, handler):
        self._handler = handler
        self.requests = []
        self._lock = threading.Lock()

    def request(self, method, url, payload=None, headers=None, timeout=None):
        with self._lock:
            self.requests.append({"method": method, "url": url})
        return self._handler(method, url)


def _make_response(
    status_code: int, body: bytes = b"", content_hash: str = ""
) -> TransportResponse:
    """构造确定性 TransportResponse；未提供 content_hash 时回退到物理 SHA256。"""
    if not content_hash:
        content_hash = compute_sha256(body)
    return TransportResponse(
        status_code=status_code,
        text=body.decode("utf-8", errors="replace"),
        raw_bytes=body,
        content_hash=content_hash,
    )


def _success_handler(body: bytes = b"// deterministic offline artifact\n"):
    return lambda method, url: _make_response(200, body)


def test_safe_filename_preserves_extension_and_prevents_collision() -> None:
    """【契约 1】防碰撞文件名算法断言"""
    url1 = "https://cloud.ikuai8.com/static/v1/app.js?v=1"
    url2 = "https://cloud.ikuai8.com/static/v2/app.js?v=2"

    name1 = safe_filename(url1)
    name2 = safe_filename(url2)

    # 1. 均保留 .js 扩展名
    assert name1.endswith(".js")
    assert name2.endswith(".js")

    # 2. 相同文件名由于 URL 哈希前缀不同，物理文件名绝对不碰撞
    assert name1 != name2

    # 3. 幂等稳定：相同 URL 计算出完全相同的文件名
    assert safe_filename(url1) == name1


def test_destination_path_organizes_by_subdomain(tmp_path: Path) -> None:
    """【契约 2】按子域建立拓扑物理目录"""
    url = "https://admin.ikuai8.com/assets/vendor.chunk.js"
    dest = destination_path(tmp_path, url)

    # 必须落在 tmp_path / admin.ikuai8.com / <name>
    assert dest.parent == tmp_path / "admin.ikuai8.com"
    assert dest.name.endswith("_vendor.chunk.js")


def test_atomic_download_and_sha256_provenance(tmp_path: Path) -> None:
    """【契约 3】离线 Mock 发包：原子落盘与物证单一来源一致性断言"""
    test_js_bytes = b"console.log('Axiom Physical Evidence Artifact');\n"
    expected_hash = compute_sha256(test_js_bytes)

    # 构建确定性离线 HttpTransport 测试桩
    fake = _FakeHttpTransport(
        lambda method, url: _make_response(
            200 if url.endswith("/bundle.js") else 404, test_js_bytes
        )
    )
    downloader = JavaScriptDownloader(
        output_dir=tmp_path,
        target="ikuai8.com",
        transport=fake,
    )

    # 1. 首次下载：应当返回 SUCCESS
    target_url = "https://api.ikuai8.com/bundle.js"
    record1 = downloader.download_single(target_url)

    assert record1.status == "SUCCESS"
    assert record1.status_code == 200
    assert record1.sha256 == expected_hash
    assert record1.size_bytes == len(test_js_bytes)

    physical_file = Path(record1.file_path)
    assert physical_file.is_file()
    assert physical_file.read_bytes() == test_js_bytes

    # 2. 物证单一来源：落盘字节即 resp.raw_bytes，存证即 resp.content_hash
    assert record1.size_bytes == len(test_js_bytes)

    # 3. 幂等复验：再次下载相同 URL，必须命中本地缓存并返回 SKIPPED
    record2 = downloader.download_single(target_url)
    assert record2.status == "SKIPPED"
    assert record2.sha256 == expected_hash


def test_download_sha256_inherits_transport_content_hash_single_source(
    tmp_path: Path,
) -> None:
    """【物证血统】DownloadRecord.sha256 必须直接继承 resp.content_hash，严禁重新计算。

    构造一个与物理 SHA256 不同的哨兵 content_hash：若生产代码重新计算 sha256(body)，
    则结果不等于哨兵值；此处断言相等，即证明物证链单一来源、未被二次加工。
    """
    body = b"console.log('provenance');\n"
    real_hash = compute_sha256(body)
    sentinel_hash = f"{real_hash}-INHERITED-NOT-RECOMPUTED"

    fake = _FakeHttpTransport(
        lambda method, url: _make_response(
            200, body, content_hash=sentinel_hash
        )
    )
    downloader = JavaScriptDownloader(output_dir=tmp_path, transport=fake)
    url = "https://api.ikuai8.com/prov.js"

    record = downloader.download_single(url)

    assert record.status == "SUCCESS"
    # 直接继承：若重新计算则等于 real_hash 而非哨兵值
    assert record.sha256 == sentinel_hash
    assert record.sha256 != real_hash
    # 落盘物理字节与 raw_bytes 完全一致
    assert Path(record.file_path).read_bytes() == body
    assert record.size_bytes == len(body)


def test_out_of_scope_rejection(tmp_path: Path) -> None:
    """【契约 4】作用域越界一票否决断言（新版：异常天然冒泡）

    下载器不再自建第二份范围判定，越界域名由底层 RoE 网关在 CurlToolAdapter 执行期
    一票否决，OutOfScopeError 穿透 HttpTransport 与 download_single 向上冒泡。
    """
    scope = ResearchScope(target_domain="ikuai8.com")
    downloader = JavaScriptDownloader(output_dir=tmp_path, scope=scope)
    out_of_scope_url = "https://malicious.evil.corp/hook.js"

    def _gateway(request: ToolRequest, scope=None) -> TransportResponse:
        # 真实 RoE 门禁：模拟底层网关在物理发包前校验
        RoEEnforcementGate.assert_allowed(
            url=request.spec.url, method=request.spec.method, scope=scope
        )
        return _make_response(200, b"x")

    with mock.patch.object(CurlToolAdapter, "execute", side_effect=_gateway):
        with pytest.raises(OutOfScopeError):
            downloader.download_single(out_of_scope_url)


def test_batch_download_and_manifest_persistence(tmp_path: Path) -> None:
    """【契约 5】批处理并发下载与清单落盘集成契约"""
    def _handler(method: str, url: str) -> TransportResponse:
        if url.endswith("404.js"):
            return _make_response(404, b"not found")
        return _make_response(200, b"var code = 1;")

    fake = _FakeHttpTransport(_handler)
    downloader = JavaScriptDownloader(
        output_dir=tmp_path / "raw_js",
        target="ikuai8.com",
        transport=fake,
    )

    urls = [
        "https://api.ikuai8.com/1.js",
        "https://api.ikuai8.com/2.js",
        "https://api.ikuai8.com/404.js",
    ]

    manifest = downloader.download_batch(urls, max_workers=2)

    assert manifest.total_requested == 3
    assert manifest.total_success == 2
    assert manifest.total_failed == 1

    # 持久化 Manifest
    manifest_file = tmp_path / "manifest.jsonl"
    downloader.save_manifest(manifest, manifest_file)

    assert manifest_file.is_file()
    lines = manifest_file.read_text(encoding="utf-8").strip().splitlines()
    assert len(lines) == 3


# =====================================================================
# D5 架构合规性负向测试 (Architecture Negative Tests)
# =====================================================================
# 【应然契约】：
#   1) 任何前端代码物理下载必须构建标准 ToolRequest 并投递至工具网关；
#   2) 必须经由统一传输层门面 HttpTransport -> CurlToolAdapter 执行；
#   3) 必须受 RoEEnforcementGate 管控，越界/排除路径须一票否决抛错；
#   4) 严禁底层裸调 httpx.Client.get；
#   5) 物证 sha256 直接继承 resp.content_hash，单一来源。
# 以下测试以真实 HttpTransport + 在网关边界 (CurlToolAdapter.execute) 设桩的方式，
# 逐条验真上述契约。
# =====================================================================


def test_download_must_construct_standard_tool_request(tmp_path: Path) -> None:
    """【D5-1】下载动作必须构建标准的 ToolRequest 并投递至工具网关。"""
    downloader = JavaScriptDownloader(output_dir=tmp_path, target="ikuai8.com")
    target_url = "https://api.ikuai8.com/gateway.js"

    captured: list = []

    def _gateway(request: ToolRequest, scope=None) -> TransportResponse:
        captured.append(request)
        return _make_response(200, b"// artifact\n")

    with mock.patch.object(CurlToolAdapter, "execute", side_effect=_gateway):
        downloader.download_single(target_url)

    # 断言网关被调用，且入参为强类型 ToolRequest
    assert len(captured) == 1, "CurlToolAdapter.execute 应被下载流程调用"
    req = captured[0]
    assert isinstance(req, ToolRequest), "下载必须构建标准 ToolRequest"
    assert req.tool_type == ToolType.CURL, "前端下载应走 CURL 工具类型"
    assert req.spec.url == target_url
    assert isinstance(req.spec, HttpSendSpec)
    assert isinstance(req.policy, ToolExecutionPolicy)


def test_download_must_route_through_curl_tool_gateway(tmp_path: Path) -> None:
    """【D5-2】物理发包必须走 CurlToolAdapter，严禁底层裸调 httpx.Client.get。"""
    downloader = JavaScriptDownloader(output_dir=tmp_path, target="ikuai8.com")
    target_url = "https://api.ikuai8.com/rawget.js"

    def _gateway(request: ToolRequest, scope=None) -> TransportResponse:
        return _make_response(200, b"raw")

    with mock.patch(
        "httpx.Client.get", return_value=httpx.Response(200, content=b"raw")
    ) as raw_httpx_get, mock.patch.object(
        CurlToolAdapter, "execute", side_effect=_gateway
    ):
        downloader.download_single(target_url)

    # D5 要求所有发包统一走网关；裸 httpx.Client.get 属于违规旁路，绝不被触发
    raw_httpx_get.assert_not_called()


def test_download_must_enforce_roe_gate_assert_allowed(tmp_path: Path) -> None:
    """【D5-3】下载必须将 scope 透传至底层网关，受 RoEEnforcementGate 管控。"""
    # 精确主机授权语义：api.ikuai8.com 未显式授权根域子域，故通过
    # included_subdomains 明确设置运行时测试范围，使 RoE 门禁按原意触发。
    scope = ResearchScope(
        target_domain="ikuai8.com",
        included_subdomains=["api.ikuai8.com"],
    )
    downloader = JavaScriptDownloader(output_dir=tmp_path, scope=scope)
    target_url = "https://api.ikuai8.com/roe.js"

    observed_scopes: list = []

    def _gateway(request: ToolRequest, scope=None) -> TransportResponse:
        observed_scopes.append(scope)
        RoEEnforcementGate.assert_allowed(
            url=request.spec.url, method=request.spec.method, scope=scope
        )
        return _make_response(200, b"// artifact\n")

    with mock.patch.object(CurlToolAdapter, "execute", side_effect=_gateway):
        downloader.download_single(target_url)

    # scope 必须被完整透传至网关执行期
    assert len(observed_scopes) == 1
    assert observed_scopes[0] is scope


def test_out_of_scope_domain_must_raise_outofscope_error(tmp_path: Path) -> None:
    """【D5-4】向越界域名发包必须一票否决抛出 OutOfScopeError（而非静默失败记录）。"""
    scope = ResearchScope(target_domain="ikuai8.com")
    downloader = JavaScriptDownloader(output_dir=tmp_path, scope=scope)
    out_of_scope_url = "https://malicious.evil.corp/hook.js"

    def _gateway(request: ToolRequest, scope=None) -> TransportResponse:
        RoEEnforcementGate.assert_allowed(
            url=request.spec.url, method=request.spec.method, scope=scope
        )
        return _make_response(200, b"x")

    with mock.patch.object(CurlToolAdapter, "execute", side_effect=_gateway):
        with pytest.raises(OutOfScopeError):
            downloader.download_single(out_of_scope_url)


def test_excluded_path_must_raise_roe_violation_error(tmp_path: Path) -> None:
    """【D5-5】命中 RoE 排除路径必须抛出 RoEBoundaryViolationError。"""
    scope = ResearchScope(
        target_domain="ikuai8.com",
        # 精确主机授权语义：显式设置运行时子域范围，使排除路径门禁先触发。
        included_subdomains=["api.ikuai8.com"],
        excluded_paths=["/admin/*"],
    )
    downloader = JavaScriptDownloader(output_dir=tmp_path, scope=scope)
    excluded_url = "https://api.ikuai8.com/admin/secret.js"

    def _gateway(request: ToolRequest, scope=None) -> TransportResponse:
        RoEEnforcementGate.assert_allowed(
            url=request.spec.url, method=request.spec.method, scope=scope
        )
        return _make_response(200, b"x")

    with mock.patch.object(CurlToolAdapter, "execute", side_effect=_gateway) as gate:
        with pytest.raises(RoEBoundaryViolationError):
            downloader.download_single(excluded_url)

        gate.assert_called_once(), "RoE 网关必须在每次发包前被命中校验"


def test_download_batch_must_use_same_gateway_for_every_request(
    tmp_path: Path,
) -> None:
    """【N6】批处理并发：每个并发请求必须 100% 复用同一网关 (HttpTransport)，零裸请求。"""
    urls = [
        "https://api.ikuai8.com/a.js",
        "https://api.ikuai8.com/b.js",
        "https://api.ikuai8.com/c.js",
    ]
    fake = _FakeHttpTransport(_success_handler(b"var code = 1;"))
    downloader = JavaScriptDownloader(output_dir=tmp_path, transport=fake)

    with mock.patch(
        "httpx.Client.get", return_value=httpx.Response(200, content=b"raw")
    ) as raw_httpx_get:
        manifest = downloader.download_batch(urls, max_workers=2)

    # 3 个并发请求全部穿透统一传输层门面
    assert manifest.total_requested == 3
    assert manifest.total_success == 3
    assert len(fake.requests) == 3, "每个并发请求必须穿透 HttpTransport"
    for req in fake.requests:
        assert req["method"] == "GET"
        assert req["url"] in urls
    # 严禁任何底层裸请求
    raw_httpx_get.assert_not_called()

