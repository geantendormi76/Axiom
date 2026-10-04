# -*- coding: utf-8 -*-
"""
Axiom 前端 JavaScript 物理下载与存证引擎契约测试
基于 httpx.MockTransport 实现 100% 完全离线、确定性验证：
1. 防碰撞文件名生成与扩展名保持；
2. 子域物理分仓拓扑映射；
3. 原子写入与物理 SHA256 存证一致性；
4. 幂等性：第二次调用自动判定为 SKIPPED；
5. 作用域越界拦截 (Out of Scope Blocking)；
6. 异常状态码 (404/500) 优雅降级不中断批处理。
"""

import hashlib
import json
from pathlib import Path
import httpx
import pytest

from axiom.recon.download import (
    JavaScriptDownloader,
    safe_filename,
    destination_path,
    compute_sha256,
)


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
    """【契约 3】离线 Mock 发包：原子落盘与 SHA256 存证一致性断言"""
    test_js_bytes = b"console.log('Axiom Physical Evidence Artifact');\n"
    expected_hash = hashlib.sha256(test_js_bytes).hexdigest()

    # 构建确定性离线 Mock 传输层
    def mock_handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/bundle.js":
            return httpx.Response(200, content=test_js_bytes)
        return httpx.Response(404)

    mock_transport = httpx.MockTransport(mock_handler)
    downloader = JavaScriptDownloader(
        output_dir=tmp_path,
        target="ikuai8.com",
        transport=mock_transport,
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

    # 2. 幂等复验：再次下载相同 URL，必须命中本地缓存并返回 SKIPPED
    record2 = downloader.download_single(target_url)
    assert record2.status == "SKIPPED"
    assert record2.sha256 == expected_hash


def test_out_of_scope_rejection(tmp_path: Path) -> None:
    """【契约 4】作用域越界一票否决断言"""
    downloader = JavaScriptDownloader(
        output_dir=tmp_path,
        target="ikuai8.com",
    )

    out_of_scope_url = "https://malicious.evil.corp/hook.js"
    record = downloader.download_single(out_of_scope_url)

    assert record.status == "FAILED"
    assert "out of scope" in (record.error_message or "").lower()


def test_batch_download_and_manifest_persistence(tmp_path: Path) -> None:
    """【契约 5】批处理并发下载与清单落盘集成契约"""
    def mock_handler(request: httpx.Request) -> httpx.Response:
        if "404" in str(request.url):
            return httpx.Response(404)
        return httpx.Response(200, content=b"var code = 1;")

    mock_transport = httpx.MockTransport(mock_handler)
    downloader = JavaScriptDownloader(
        output_dir=tmp_path / "raw_js",
        target="ikuai8.com",
        transport=mock_transport,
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
