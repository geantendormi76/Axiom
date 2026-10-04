# -*- coding: utf-8 -*-
"""
Axiom 前端 JavaScript 物理下载与密码学存证引擎 (Cryptographic Provenance Downloader)
职责：
1. 建立子域物理隔离目录 (output_dir / hostname / filename)；
2. 构造唯一且保留扩展名的防碰撞文件名 (16位URL哈希前缀)；
3. 原子化文件落盘 (Atomic Write)，杜绝中断残碎文件；
4. 物理 SHA256 存证计算并输出结构化清单 (Evidence Manifest)；
5. 幂等性校验：已存在且有效的文件自动跳过，支持断点续传。
"""

from __future__ import annotations

import concurrent.futures
from datetime import datetime, timezone
import hashlib
import json
from dataclasses import asdict, dataclass, field
from pathlib import Path
import re
from typing import Any, Callable, Iterable, List, Optional
from urllib.parse import urlsplit

import httpx

from axiom.recon.katana import is_target_host

DEFAULT_USER_AGENT = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
    "AppleWebKit/537.36 (KHTML, like Gecko) "
    "Chrome/124.0.0.0 Safari/537.36 Axiom/1.0"
)


def safe_filename(url: str) -> str:
    """
    基于 URL 生成防碰撞且保留扩展名的物理文件名。
    结构: {16位URL摘要}_{清洗后的文件名}
    """
    parsed = urlsplit(url)
    raw_name = Path(parsed.path).name or "index.js"
    # 清洗非法路径字符，仅保留安全字母、数字、点号、连字符与下划线
    clean_name = re.sub(r"[^A-Za-z0-9._-]+", "_", raw_name)
    if not clean_name.lower().endswith((".js", ".mjs", ".cjs")):
        clean_name += ".js"

    # 计算确定性 URL 哈希前缀，彻底解决同名路径文件覆盖冲突
    digest_prefix = hashlib.sha256(url.encode("utf-8")).hexdigest()[:16]
    return f"{digest_prefix}_{clean_name}"


def destination_path(output_dir: Path, url: str) -> Path:
    """计算文件在本地镜像仓库中的目标存储路径"""
    parsed = urlsplit(url)
    hostname = (parsed.hostname or "unknown-host").lower().rstrip(".")
    filename = safe_filename(url)
    return output_dir / hostname / filename


def compute_sha256(data: bytes) -> str:
    """计算原始二进制字节的 SHA256 哈希存证"""
    return hashlib.sha256(data).hexdigest()


@dataclass(frozen=True)
class DownloadRecord:
    """单份前端代码物理存证记录"""
    source_url: str
    hostname: str
    file_path: str
    sha256: str
    size_bytes: int
    status: str  # "SUCCESS", "SKIPPED", "FAILED"
    status_code: Optional[int] = None
    error_message: Optional[str] = None
    downloaded_at: str = field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat()
    )

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> DownloadRecord:
        return cls(**data)


@dataclass(frozen=True)
class DownloadManifest:
    """整批下载任务的存证底账实体"""
    target: str
    records: List[DownloadRecord] = field(default_factory=list)
    total_requested: int = 0
    total_success: int = 0
    total_skipped: int = 0
    total_failed: int = 0


class JavaScriptDownloader:
    """
    高并发、安全、幂等的前端代码物理下载器
    """

    def __init__(
        self,
        output_dir: Path | str,
        target: Optional[str] = None,
        timeout: float = 15.0,
        verify_tls: bool = True,
        custom_headers: Optional[dict[str, str]] = None,
        transport: Optional[httpx.BaseTransport] = None,
    ) -> None:
        self.output_dir = Path(output_dir)
        self.target = target
        self.timeout = timeout
        self.verify_tls = verify_tls
        self.headers = {"User-Agent": DEFAULT_USER_AGENT}
        if custom_headers:
            self.headers.update(custom_headers)
        self.transport = transport

    def _create_client(self) -> httpx.Client:
        return httpx.Client(
            verify=self.verify_tls,
            timeout=self.timeout,
            headers=self.headers,
            transport=self.transport,
            follow_redirects=True,
        )

    def download_single(
        self,
        url: str,
        client: Optional[httpx.Client] = None,
    ) -> DownloadRecord:
        """执行单文件下载、原子落盘与 SHA256 存证"""
        parsed = urlsplit(url)
        hostname = (parsed.hostname or "unknown-host").lower().rstrip(".")

        # 1. 授权范围前置门禁断言
        if self.target and not is_target_host(hostname, self.target):
            return DownloadRecord(
                source_url=url,
                hostname=hostname,
                file_path="",
                sha256="",
                size_bytes=0,
                status="FAILED",
                error_message=f"Host out of scope: {hostname} not in {self.target}",
            )

        target_file = destination_path(self.output_dir, url)

        # 2. 幂等性校验：如果本地文件已完好存在，自动计算哈希并标记 SKIPPED
        if target_file.is_file() and target_file.stat().st_size > 0:
            content_bytes = target_file.read_bytes()
            existing_hash = compute_sha256(content_bytes)
            return DownloadRecord(
                source_url=url,
                hostname=hostname,
                file_path=str(target_file.resolve()),
                sha256=existing_hash,
                size_bytes=len(content_bytes),
                status="SKIPPED",
                status_code=200,
            )

        # 3. 准备物理目录
        target_file.parent.mkdir(parents=True, exist_ok=True)
        temp_file = target_file.with_name(f"{target_file.name}.tmp")

        # 4. 执行物理网络发包与原子落盘
        active_client = client or self._create_client()
        own_client = client is None

        try:
            resp = active_client.get(url)
            if resp.status_code != 200:
                return DownloadRecord(
                    source_url=url,
                    hostname=hostname,
                    file_path="",
                    sha256="",
                    size_bytes=0,
                    status="FAILED",
                    status_code=resp.status_code,
                    error_message=f"HTTP status {resp.status_code}",
                )

            body_bytes = resp.content
            digest = compute_sha256(body_bytes)

            # 原子写入：先写入临时文件，再执行原子替换，确保绝对不留下损坏碎片
            temp_file.write_bytes(body_bytes)
            temp_file.replace(target_file)

            return DownloadRecord(
                source_url=url,
                hostname=hostname,
                file_path=str(target_file.resolve()),
                sha256=digest,
                size_bytes=len(body_bytes),
                status="SUCCESS",
                status_code=200,
            )
        except Exception as exc:
            if temp_file.exists():
                temp_file.unlink(missing_ok=True)
            return DownloadRecord(
                source_url=url,
                hostname=hostname,
                file_path="",
                sha256="",
                size_bytes=0,
                status="FAILED",
                error_message=str(exc),
            )
        finally:
            if own_client:
                active_client.close()

    def download_batch(
        self,
        urls: Iterable[str],
        max_workers: int = 8,
        on_progress: Optional[Callable[[DownloadRecord], None]] = None,
    ) -> DownloadManifest:
        """并发工作池物理批量下载"""
        unique_urls = sorted(list({u.strip() for u in urls if u.strip()}))
        records: List[DownloadRecord] = []
        target_name = self.target or "default-target"

        success_cnt = 0
        skipped_cnt = 0
        failed_cnt = 0

        # 全局复用长连接池客户端
        with self._create_client() as shared_client:
            with concurrent.futures.ThreadPoolExecutor(max_workers=max_workers) as executor:
                future_map = {
                    executor.submit(self.download_single, u, shared_client): u
                    for u in unique_urls
                }

                for future in concurrent.futures.as_completed(future_map):
                    rec = future.result()
                    records.append(rec)
                    if rec.status == "SUCCESS":
                        success_cnt += 1
                    elif rec.status == "SKIPPED":
                        skipped_cnt += 1
                    else:
                        failed_cnt += 1

                    if on_progress:
                        on_progress(rec)

        # 排序保持确定性
        records.sort(key=lambda r: r.source_url)

        return DownloadManifest(
            target=target_name,
            records=records,
            total_requested=len(unique_urls),
            total_success=success_cnt,
            total_skipped=skipped_cnt,
            total_failed=failed_cnt,
        )

    @classmethod
    def save_manifest(
        cls,
        manifest: DownloadManifest,
        output_path: Path | str,
    ) -> None:
        """将下载存证清单原子落盘为 JSONL 文件"""
        p = Path(output_path)
        p.parent.mkdir(parents=True, exist_ok=True)
        tmp_p = p.with_name(f"{p.name}.tmp")

        with tmp_p.open("w", encoding="utf-8") as f:
            for rec in manifest.records:
                f.write(json.dumps(rec.to_dict(), ensure_ascii=False) + "\n")

        tmp_p.replace(p)
