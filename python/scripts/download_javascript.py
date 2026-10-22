#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Axiom JavaScript 批量下载 CLI (Canonical JS Downloader Entry)

用途：
    消费 `recon_crawl.py` 产出的 `javascript.jsonl`（或任意 URL 清单），
    经单一物理出口批量下载前端代码并生成密码学存证清单（SHA-256 / per-host 目录）。

Fail-Closed：
    - 每条 URL 的主机必须**精确等于** `--target`（ADR 0011），否则拒绝下载并记录原因；
    - 缺省 TLS 校验开启（无 --insecure 逃生口）；
    - 越界/校验失败不猜测、不替代，全部在汇总中如实计数。

典型用法：

    uv run --project python python python/scripts/download_javascript.py \\
        --input artifacts/recon/<host>/javascript.jsonl \\
        --target <host> \\
        --authorization-record configs/local/authorized_canary.json \\
        --output-dir tmp/raw_js/<host> \\
        --manifest artifacts/recon/<host>/js-manifest.jsonl \\
        --workers 4 --rate-limit 1.0
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import List, Optional, Tuple
from urllib.parse import urlsplit

REPO_ROOT = Path(__file__).resolve().parents[2]
SRC_DIR = REPO_ROOT / "python" / "packages" / "core" / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from axiom.brain.scope import ResearchScope, load_authorization_record, _normalize_host  # noqa: E402
from axiom.recon.download import JavaScriptDownloader  # noqa: E402
from axiom.tools.ratelimit import (  # noqa: E402
    configure_global_concurrency,
    configure_global_rate_limit,
    reset_global_concurrency,
    reset_global_rate_limit,
)


def parse_args(args: Optional[List[str]] = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Axiom JS 批量下载（精确主机 + 存证清单）")
    parser.add_argument("--input", type=Path, required=True, help="javascript.jsonl 或 URL 清单")
    parser.add_argument("--target", type=str, required=True, help="授权目标主机（精确匹配）")
    parser.add_argument("--output-dir", type=Path, required=True, help="JS 物理落盘目录")
    parser.add_argument("--manifest", type=Path, required=True, help="存证清单输出路径（JSONL）")
    parser.add_argument("--authorization-record", type=Path, default=None, help="法定授权凭证 JSON")
    parser.add_argument("--workers", type=int, default=4, help="并发下载线程数（默认 4）")
    parser.add_argument("--timeout", type=int, default=15, help="单文件超时秒数（默认 15）")
    parser.add_argument(
        "--max-files", type=int, default=200, help="最多下载文件数（默认 200，0=不限）"
    )
    parser.add_argument(
        "--rate-limit", type=float, default=1.0, help="全局最小请求间隔秒数（默认 1.0；0=关闭）"
    )
    parser.add_argument(
        "--max-concurrency", type=int, default=4, help="全局同时在飞请求上限（默认 4；0=不限制）"
    )
    return parser.parse_args(args)


def load_url_entries(path: Path | str) -> List[str]:
    """
    读取 URL 清单：同时支持 JSONL（含 `url` 字段）与纯文本（每行一个 URL）。
    保持输入顺序并去重。
    """
    p = Path(path)
    if not p.is_file():
        raise FileNotFoundError(f"Input not found: {p}")
    urls: List[str] = []
    seen: set[str] = set()
    for line in p.read_text(encoding="utf-8", errors="ignore").splitlines():
        text = line.strip()
        if not text or text.startswith("#"):
            continue
        candidate = text
        if text.startswith("{"):
            try:
                obj = json.loads(text)
            except json.JSONDecodeError:
                continue
            candidate = str(obj.get("url") or obj.get("endpoint") or "").strip()
        if not candidate:
            continue
        if candidate in seen:
            continue
        seen.add(candidate)
        urls.append(candidate)
    return urls


def partition_by_host(urls: List[str], target: str) -> Tuple[List[str], List[Tuple[str, str]]]:
    """
    按精确主机切分：返回 (允许下载, [(被拒 URL, 原因)])。

    只做字符串级主机精确匹配，不做 DNS 解析，不做后缀放行（ADR 0011）。
    """
    target_norm = _normalize_host(target)
    allowed: List[str] = []
    rejected: List[Tuple[str, str]] = []
    for url in urls:
        parsed = urlsplit(url)
        if parsed.scheme.lower() not in ("http", "https"):
            rejected.append((url, "SCHEME_NOT_ALLOWED"))
            continue
        try:
            host = _normalize_host(parsed.hostname or "")
        except ValueError:
            rejected.append((url, "INVALID_HOST"))
            continue
        if host != target_norm:
            rejected.append((url, "HOST_NOT_EXACT_MATCH"))
            continue
        allowed.append(url)
    return allowed, rejected


def main(args: Optional[List[str]] = None) -> int:
    ns = parse_args(args)
    urls = load_url_entries(ns.input)
    if not urls:
        print("❌ 输入清单为空，未发出任何请求。")
        return 1

    allowed, rejected = partition_by_host(urls, ns.target)
    if ns.max_files and ns.max_files > 0:
        allowed = allowed[: ns.max_files]
    for url, reason in rejected[:20]:
        print(f"    REJECT {reason}  {url}")
    if not allowed:
        print("❌ 没有任何 URL 通过精确主机校验，未发出任何请求。")
        return 1

    auth_record = load_authorization_record(ns.authorization_record)
    scope = ResearchScope(
        target_domain=ns.target,
        included_subdomains=[],
        allowed_methods=["GET", "HEAD"],
        allow_destructive=False,
        authorization_record=auth_record,
    )
    downloader = JavaScriptDownloader(
        output_dir=ns.output_dir,
        target=ns.target,
        scope=scope,
        timeout=float(ns.timeout),
        verify_tls=True,
    )

    configure_global_rate_limit(ns.rate_limit)
    configure_global_concurrency(ns.max_concurrency)
    try:
        manifest = downloader.download_batch(allowed, max_workers=max(1, ns.workers))
    finally:
        reset_global_rate_limit()
        reset_global_concurrency()

    JavaScriptDownloader.save_manifest(manifest, ns.manifest)
    print(
        f"[*] 请求 {manifest.total_requested}；成功 {manifest.total_success}；"
        f"跳过(已存在) {manifest.total_skipped}；失败 {manifest.total_failed}；"
        f"拒绝(越界/非法) {len(rejected)}"
    )
    for record in manifest.records:
        marker = "OK " if record.status in ("SUCCESS", "SKIPPED") else "ERR"
        print(f"    {marker} {record.status:<8} {record.source_url}  {record.sha256[:12]}")
    print(f"[+] JS 目录: {ns.output_dir}")
    print(f"[+] 存证清单: {ns.manifest}")
    return 0 if manifest.total_success or manifest.total_skipped else 3


if __name__ == "__main__":
    raise SystemExit(main())
