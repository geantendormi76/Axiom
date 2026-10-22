#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Axiom 原生内容发现 CLI (Native Content Discovery)

用途：
    存活目标 -> 隐藏路径 / 备份文件 / source map / 配置暴露 / 受保护端点。
    词表借用 SecLists 约定；全部请求经单一物理出口（HttpTransport → CurlToolAdapter）。

典型用法：

    uv run --project python python python/scripts/recon_discover.py \\
        --base-url https://www.ikuai8.com \\
        --authorization-record configs/local/authorized_canary.json \\
        --wordlist third_party/seclists/Discovery/Web-Content/raft-small-directories.txt \\
        --urls artifacts/recon/<host>/urls.jsonl \\
        --out-dir artifacts/recon/<host>/discovery \\
        --max-requests 300 --rate-limit 1.0 --max-concurrency 2 --stop-on-waf 5

判定：随机路径做软 404 基线；2xx 需与基线不同，3xx 需 Location 不同，401/403 记为受保护端点。
退出码：0 完成；1 参数/环境错误；2 未发出任何请求。
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import List, Optional

REPO_ROOT = Path(__file__).resolve().parents[2]
SRC_DIR = REPO_ROOT / "python" / "packages" / "core" / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from axiom.brain.scope import load_authorization_record  # noqa: E402
from axiom.recon.discovery import (  # noqa: E402
    ContentDiscovery,
    DiscoveryConfig,
    write_discovery_artifacts,
)
from axiom.recon.probe import build_host_scope  # noqa: E402
from axiom.tools.capability import canonical_capability_context  # noqa: E402
from axiom.tools.ratelimit import (  # noqa: E402
    configure_global_concurrency,
    configure_global_rate_limit,
    reset_global_concurrency,
    reset_global_rate_limit,
)
from axiom.tools.transport import HttpTransport  # noqa: E402


def parse_args(args: Optional[List[str]] = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Axiom 原生内容发现（只读 GET + 404 基线差分）")
    parser.add_argument("--base-url", type=str, required=True, help="目标基地址（含 scheme/host/port）")
    parser.add_argument("--target-domain", type=str, default="", help="授权目标主机（缺省从 base-url 解析）")
    parser.add_argument("--authorization-record", type=Path, default=None, help="法定授权凭证 JSON")
    parser.add_argument("--wordlist", type=Path, default=None, help="词表路径（SecLists 格式）")
    parser.add_argument("--wordlist-limit", type=int, default=0, help="最多读取词表行数（0=全部）")
    parser.add_argument("--urls", type=Path, default=None, help="已发现 URL 的 JSONL（用于派生备份/source-map）")
    parser.add_argument("--out-dir", type=Path, required=True, help="产物输出目录")
    parser.add_argument("--max-requests", type=int, default=300, help="物理请求硬上限（默认 300）")
    parser.add_argument("--timeout", type=int, default=8, help="单请求超时秒数")
    parser.add_argument("--rate-limit", type=float, default=1.0, help="全局最小请求间隔秒数（0=关闭）")
    parser.add_argument("--max-concurrency", type=int, default=2, help="全局同时在飞请求上限（0=不限制）")
    parser.add_argument("--stop-on-waf", type=int, default=5, help="429/406 达到该值即停（0=不停）")
    parser.add_argument("--no-variants", action="store_true", help="只跑词表，不派生备份/配置探针")
    return parser.parse_args(args)


def _load_seed_urls(path: Optional[Path]) -> List[str]:
    if path is None:
        return []
    if not path.is_file():
        raise FileNotFoundError(f"URLs file not found: {path}")
    seeds: List[str] = []
    for line in path.read_text(encoding="utf-8", errors="ignore").splitlines():
        text = line.strip()
        if not text:
            continue
        if text.startswith("{"):
            try:
                obj = json.loads(text)
            except json.JSONDecodeError:
                continue
            text = str(obj.get("url") or obj.get("endpoint") or "").strip()
        if text.startswith(("http://", "https://")):
            seeds.append(text)
    return seeds


def main(args: Optional[List[str]] = None) -> int:
    ns = parse_args(args)
    from urllib.parse import urlparse

    parsed = urlparse(ns.base_url)
    target = ns.target_domain or (parsed.hostname or "")
    if not target:
        print("❌ 无法确定目标主机。")
        return 1

    auth_record = load_authorization_record(ns.authorization_record)
    if auth_record is None:
        print("⚠️  无有效授权记录：外部主机将在物理发包前被阻断。")

    scope = build_host_scope(target, auth_record)
    transport = HttpTransport(
        scope=scope,
        default_timeout=ns.timeout,
        skill_context=canonical_capability_context("curl"),
    )
    seeds = _load_seed_urls(ns.urls) or [ns.base_url.rstrip("/") + "/"]

    configure_global_rate_limit(ns.rate_limit)
    configure_global_concurrency(ns.max_concurrency)
    try:
        discovery = ContentDiscovery(
            transport=transport,
            scope=scope,
            config=DiscoveryConfig(
                max_requests=ns.max_requests,
                timeout=ns.timeout,
                include_variants=not ns.no_variants,
                stop_on_waf=ns.stop_on_waf,
            ),
        )
        result = discovery.run(
            base_url=ns.base_url,
            wordlist_path=ns.wordlist,
            seed_urls=seeds,
            wordlist_limit=ns.wordlist_limit,
        )
    finally:
        reset_global_rate_limit()
        reset_global_concurrency()

    paths = write_discovery_artifacts(result, ns.out_dir)
    summary = result.to_summary()
    print(
        f"[*] 候选 {summary['candidates']}；请求 {summary['requests']}；"
        f"命中 {summary['hits']}（受保护 {summary['protected_hits']}）；"
        f"WAF {summary['waf_hits']}；预算耗尽={summary['budget_exhausted']}"
    )
    for hit in result.hits[:30]:
        marker = "PROTECTED" if hit.protected else "HIT"
        print(f"    {marker:9} {hit.status_code:3} {hit.url}  ({hit.reason})")
    print(f"[+] 产物: {paths['all']} / {paths['hits']} / {paths['summary']}")

    if result.requests == 0:
        print("❌ 零物理请求：目标被门禁阻断或参数非法。")
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
