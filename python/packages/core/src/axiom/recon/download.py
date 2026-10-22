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
from dataclasses import asdict, dataclass, field, replace
from pathlib import Path
import re
from typing import Any, Callable, Iterable, List, Optional
from urllib.parse import urlsplit

from axiom.brain.scope import (
    OutOfScopeError,
    RoEBoundaryViolationError,
    ResearchScope,
)
from axiom.recon.evidence_binding import (
    artifact_provenance_ref,
    bind_artifact_provenance,
)
from axiom.tools.capability import canonical_capability_context
from axiom.tools.transport import HttpTransport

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
    # Evidence Identity 链绑定结果（Recon artifact → Evidence identity）。
    # evidence_id：复用 EvidenceRecord canonical identity 规则生成的证据身份。
    # evidence_ref：PRIMARY_ARTIFACT_PROVENANCE 类型 EvidenceRef 的序列化底账。
    evidence_id: str = ""
    evidence_ref: Optional[str] = ""

    def bind_evidence_identity(
        self, run_id: str, attempt_id: int
    ) -> "DownloadRecord":
        """将 Recon artifact 绑定到 Evidence Identity (Fail-Closed)。

        冻结数据类不可原地变异，返回绑定后的新实例：
            evidence_id = f"ev:{run_id}:{attempt_id}:{sha256[:32]}"
        sha256 缺失时由 binding 门面一票否决并抛出异常，绝不放行空 evidence_id。
        """
        evidence_id = bind_artifact_provenance(self, run_id, attempt_id)
        ref = artifact_provenance_ref(self, run_id, attempt_id)
        return replace(
            self,
            evidence_id=evidence_id,
            evidence_ref=json.dumps(ref.to_dict(), ensure_ascii=False),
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
        scope: Optional[ResearchScope] = None,
        timeout: float = 15.0,
        verify_tls: bool = True,
        custom_headers: Optional[dict[str, str]] = None,
        transport: Optional[HttpTransport] = None,
    ) -> None:
        self.output_dir = Path(output_dir)
        self.target = target
        self.timeout = timeout
        self.verify_tls = verify_tls
        self.headers = {"User-Agent": DEFAULT_USER_AGENT}
        if custom_headers:
            self.headers.update(custom_headers)

        # 统一单一 RoE：未显式提供 scope 时，由 target 自动派生 ResearchScope，
        # 杜绝下载器内部再自建第二份范围判定逻辑。
        if scope is None and target is not None:
            scope = ResearchScope(target_domain=target)
        self.scope = scope

        # 统一门面依赖：所有实际出网 100% 委托 HttpTransport (底层即 Tool Gateway)。
        self.transport = transport or HttpTransport(
            scope=self.scope,
            skill_context=canonical_capability_context("curl"),
        )

    def download_single(self, url: str) -> DownloadRecord:
        """执行单文件下载、原子落盘与密码学存证

        所有物理发包统一经由 self.transport (HttpTransport / Tool Gateway) 完成；
        作用域越界 (越界域名 / 排除路径 / 非授权动词) 由底层 RoE 网关一票否决，
        OutOfScopeError / RoEBoundaryViolationError 天然冒泡，绝不静默吞异常。
        """
        parsed = urlsplit(url)
        hostname = (parsed.hostname or "unknown-host").lower().rstrip(".")

        target_file = destination_path(self.output_dir, url)

        # 1. 幂等性校验：如果本地文件已完好存在，直接复用既有物证并标记 SKIPPED
        if target_file.is_file() and target_file.stat().st_size > 0:
            content_bytes = target_file.read_bytes()
            return DownloadRecord(
                source_url=url,
                hostname=hostname,
                file_path=str(target_file.resolve()),
                sha256=compute_sha256(content_bytes),
                size_bytes=len(content_bytes),
                status="SKIPPED",
                status_code=200,
            )

        # 2. 经统一传输层门面发包；越界异常在此天然冒泡，不进入 FAILED 静默分支
        try:
            resp = self.transport.request(method="GET", url=url)
        except (OutOfScopeError, RoEBoundaryViolationError):
            raise
        except Exception as exc:
            # 非作用域的网络层异常优雅降级为 FAILED，保证批处理不中断
            return DownloadRecord(
                source_url=url,
                hostname=hostname,
                file_path="",
                sha256="",
                size_bytes=0,
                status="FAILED",
                error_message=str(exc),
            )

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

        # 3. 物证直接继承：落盘 resp.raw_bytes，存证直接复用 resp.content_hash，
        #    严禁重新计算导致第二物证链
        body_bytes = resp.raw_bytes

        # 4. 原子写入：先写入临时文件，再执行原子替换，确保绝对不留下损坏碎片
        target_file.parent.mkdir(parents=True, exist_ok=True)
        temp_file = target_file.with_name(f"{target_file.name}.tmp")
        try:
            temp_file.write_bytes(body_bytes)
            temp_file.replace(target_file)
        except Exception:
            if temp_file.exists():
                temp_file.unlink(missing_ok=True)
            raise

        return DownloadRecord(
            source_url=url,
            hostname=hostname,
            file_path=str(target_file.resolve()),
            sha256=resp.content_hash,
            size_bytes=len(resp.raw_bytes),
            status="SUCCESS",
            status_code=resp.status_code,
        )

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

        # 并发线程安全：每个并发任务 100% 复用 self.download_single，
        # 确保每一个并发请求全部穿透统一传输层门面 (HttpTransport / Tool Gateway)。
        with concurrent.futures.ThreadPoolExecutor(max_workers=max_workers) as executor:
            future_map = {
                executor.submit(self.download_single, u): u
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
