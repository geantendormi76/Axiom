#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Axiom 原生主机存活探针 CLI (Native Recon Probe)

用途：
    候选主机清单 -> 授权范围内的 Web 存活资产 + 基础画像。
    替代外部 ProjectDiscovery `httpx`：出网仍 100% 经 Axiom 单一物理出口
    (HttpTransport -> CurlToolAdapter)，每一跳都前置 RoE 门禁。

典型用法：

    uv run --project python python python/scripts/recon_probe.py \\
        --hosts tmp/ikuai_hosts.txt \\
        --authorization-record configs/local/authorized_canary.json \\
        --out-dir artifacts/recon/ikuai \\
        --timeout 8 --delay 1.0

产物（out-dir）：
    probe.jsonl / live_hosts.jsonl / probe-summary.json

退出码：
    0  已落盘（部分主机被授权门禁阻断时仍为 0，阻断原因写入产物）
    2  全部主机被门禁阻断（没有任何物理请求发出）
    1  参数或环境错误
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

from axiom.brain.scope import load_authorization_record  # noqa: E402
from axiom.tools.ratelimit import (  # noqa: E402
    configure_global_concurrency,
    configure_global_rate_limit,
    reset_global_concurrency,
    reset_global_rate_limit,
)
from axiom.recon.probe import (  # noqa: E402
    DEFAULT_SCHEME_ORDER,
    HostProbeEngine,
    load_hosts_file,
    write_probe_artifacts,
)


def parse_args(args: Optional[List[str]] = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Axiom 原生主机存活探针（单物理出口 + RoE 前置门禁 + 节流）"
    )
    parser.add_argument("--hosts", type=Path, required=True, help="主机清单文件（每行一个）")
    parser.add_argument("--out-dir", type=Path, required=True, help="产物输出目录")
    parser.add_argument(
        "--authorization-record",
        type=Path,
        default=None,
        help="法定授权凭证 JSON（缺省时外部主机保持 Fail-Closed）",
    )
    parser.add_argument("--timeout", type=int, default=8, help="单次请求超时秒数（默认 8）")
    parser.add_argument(
        "--delay", type=float, default=1.0, help="请求间隔秒数（默认 1.0，防突发负载）"
    )
    parser.add_argument("--max-hosts", type=int, default=0, help="最多探测主机数（0=不限）")
    parser.add_argument("--rate-limit", type=float, default=1.0, help="全局最小请求间隔秒数（默认 1.0；0=关闭）")
    parser.add_argument("--max-concurrency", type=int, default=4, help="全局同时在飞请求上限（默认 4；0=不限制）")
    parser.add_argument(
        "--schemes",
        type=str,
        default=",".join(DEFAULT_SCHEME_ORDER),
        help="协议尝试顺序（默认 https,http）",
    )
    return parser.parse_args(args)


def main(args: Optional[List[str]] = None) -> int:
    ns = parse_args(args)

    hosts = load_hosts_file(ns.hosts)
    if ns.max_hosts and ns.max_hosts > 0:
        hosts = hosts[: ns.max_hosts]
    if not hosts:
        print("❌ 主机清单为空（或全部非法），未发出任何请求。")
        return 1

    auth_record = load_authorization_record(ns.authorization_record)
    if auth_record is None:
        print(
            "⚠️  未提供有效授权记录：外部主机将在物理发包前被 RoE 门禁阻断 "
            "(Fail-Closed)。"
        )

    schemes = tuple(s.strip().lower() for s in ns.schemes.split(",") if s.strip())
    engine = HostProbeEngine(
        authorization_record=auth_record,
        timeout_seconds=ns.timeout,
        delay_seconds=max(0.0, ns.delay),
        scheme_order=schemes or DEFAULT_SCHEME_ORDER,
    )

    print(f"[*] 目标主机数: {len(hosts)}；协议顺序: {','.join(engine.scheme_order)}")
    configure_global_rate_limit(ns.rate_limit)
    configure_global_concurrency(ns.max_concurrency)
    try:
        results = engine.probe_hosts(hosts)
    finally:
        reset_global_rate_limit()
        reset_global_concurrency()
    paths = write_probe_artifacts(results, ns.out_dir)

    live = [r for r in results if r.is_live]
    blocked = [r for r in results if r.blocked_reason]
    print(f"[*] 物理请求数: {engine.request_count}")
    print(f"[+] 存活: {len(live)}；阻断: {len(blocked)}；无响应: {len(results) - len(live) - len(blocked)}")
    for r in live:
        rec = r.live_record
        title = f" | {rec.title}" if rec and rec.title else ""
        print(f"    {rec.status_code}  {rec.url}{title}" if rec else f"    live {r.host}")
    for r in blocked:
        print(f"    BLOCKED {r.host}: {r.blocked_reason}")
    print(f"[+] 产物: {paths['probe']} / {paths['live_hosts']} / {paths['summary']}")

    if blocked and len(blocked) == len(results):
        print("❌ 全部主机被授权门禁阻断，未产生任何有效资产。")
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
