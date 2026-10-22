#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Axiom 原生有界爬取 CLI (Native Bounded Crawl, Katana-equivalent)

用途：
    存活主机 -> URL 资产 / JavaScript 资产（KatanaNormalizer 兼容视图）+ 原始事实层。
    出网 100% 经 Axiom 单一物理出口；每次请求前置 RoE 门禁；跨主机链接不入队。

典型用法：

    uv run --project python python python/scripts/recon_crawl.py \\
        --seeds tmp/live_seeds.txt \\
        --target-domain <host> \\
        --authorization-record configs/local/authorized_canary.json \\
        --out-dir artifacts/recon/<host> \\
        --max-depth 2 --max-requests 200 --rate-limit 1.0

产物（out-dir）：
    crawl.jsonl / urls.jsonl / javascript.jsonl / crawl-summary.json

退出码：
    0  已落盘    1  参数/环境错误    2  全部种子被门禁阻断（零物理请求）
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path
from typing import List, Optional

REPO_ROOT = Path(__file__).resolve().parents[2]
SRC_DIR = REPO_ROOT / "python" / "packages" / "core" / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from axiom.brain.scope import ResearchScope, load_authorization_record  # noqa: E402
from axiom.recon.crawl import (  # noqa: E402
    CrawlConfig,
    Crawler,
    load_seed_urls,
    write_crawl_artifacts,
)
from axiom.tools.capability import canonical_capability_context  # noqa: E402
from axiom.tools.ratelimit import (  # noqa: E402
    configure_global_concurrency,
    configure_global_rate_limit,
    reset_global_concurrency,
    reset_global_rate_limit,
)
from axiom.tools.transport import HttpTransport  # noqa: E402


def parse_args(args: Optional[List[str]] = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Axiom 原生有界爬取（单一物理出口 + 逐跳 RoE + 硬上限）"
    )
    parser.add_argument("--seeds", type=Path, required=True, help="种子清单（URL 或裸主机名，每行一个）")
    parser.add_argument("--target-domain", type=str, required=True, help="授权目标主机（精确匹配）")
    parser.add_argument("--out-dir", type=Path, required=True, help="产物输出目录")
    parser.add_argument("--authorization-record", type=Path, default=None, help="法定授权凭证 JSON")
    parser.add_argument("--max-depth", type=int, default=2, help="最大爬取深度（默认 2）")
    parser.add_argument("--max-requests", type=int, default=200, help="物理请求硬上限（默认 200）")
    parser.add_argument("--max-pages", type=int, default=100, help="HTML 页面硬上限（默认 100）")
    parser.add_argument("--timeout", type=int, default=8, help="单请求超时秒数（默认 8）")
    parser.add_argument("--delay", type=float, default=0.0, help="请求间额外延迟秒数（默认 0）")
    parser.add_argument(
        "--rate-limit", type=float, default=1.0, help="全局最小请求间隔秒数（默认 1.0；0=关闭）"
    )
    parser.add_argument("--max-concurrency", type=int, default=4, help="全局同时在飞请求上限（默认 4；0=不限制）")
    parser.add_argument(
        "--default-scheme", type=str, default="https", help="裸主机名补全协议（默认 https）"
    )
    return parser.parse_args(args)


def main(args: Optional[List[str]] = None) -> int:
    ns = parse_args(args)
    seeds = load_seed_urls(ns.seeds, default_scheme=ns.default_scheme)
    if not seeds:
        print("❌ 种子清单为空，未发出任何请求。")
        return 1

    auth_record = load_authorization_record(ns.authorization_record)
    if auth_record is None:
        print("⚠️  无有效授权记录：外部主机将在物理发包前被 RoE 门禁阻断。")

    scope = ResearchScope(
        target_domain=ns.target_domain,
        included_subdomains=[],
        allowed_methods=["GET", "HEAD"],
        allow_destructive=False,
        authorization_record=auth_record,
    )
    transport = HttpTransport(
        scope=scope,
        default_timeout=ns.timeout,
        skill_context=canonical_capability_context("curl"),
    )
    configure_global_rate_limit(ns.rate_limit)
    configure_global_concurrency(ns.max_concurrency)
    try:
        crawler = Crawler(
            transport=transport,
            scope=scope,
            target=ns.target_domain,
            config=CrawlConfig(
                max_depth=ns.max_depth,
                max_requests=ns.max_requests,
                max_pages=ns.max_pages,
                timeout=ns.timeout,
            ),
            delay_seconds=max(0.0, ns.delay),
        )
        result = crawler.crawl(seeds)
    finally:
        reset_global_rate_limit()
        reset_global_concurrency()

    paths = write_crawl_artifacts(result, ns.out_dir)
    summary = result.to_summary()
    print(
        f"[*] 请求 {summary['requests']} 次；页面 {summary['pages_fetched']}；"
        f"URL 资产 {summary['url_assets']}；JS 资产 {summary['javascript_assets']}；"
        f"越界过滤 {summary['filtered_out_of_scope']}；预算耗尽={summary['budget_exhausted']}"
    )
    for record in result.records[:10]:
        print(f"    {record.status_code or 'ERR'}  {record.url}  (depth={record.depth})")
    print(f"[+] 产物: {paths['crawl']} / {paths['urls']} / {paths['javascript']} / {paths['summary']}")

    if result.requests == 0:
        print("❌ 零物理请求：全部种子被门禁阻断或非法。")
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
