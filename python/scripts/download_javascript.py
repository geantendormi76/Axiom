#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Axiom 命令行工具：前端 JavaScript 并发物理下载与 SHA256 存证器
从规范化的资产清单中提取 JS URL，并发执行物理下载、原子落盘并生成存证清单 manifest.jsonl。
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
SRC_DIR = REPO_ROOT / "python" / "packages" / "core" / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from axiom.recon.download import JavaScriptDownloader


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Axiom 前端 JavaScript 并发物理下载与 SHA256 存证器")
    parser.add_argument("--input", "-i", type=Path, required=True, help="待下载的 JavaScript 清单路径 (.jsonl 或文本)")
    parser.add_argument("--output-dir", "-o", type=Path, required=True, help="物理存储目标目录 (如 data/targets/<target>/raw_js)")
    parser.add_argument("--manifest", "-m", type=Path, required=True, help="存证清单文件输出路径 (如 tmp/<target>_manifest.jsonl)")
    parser.add_argument("--target", "-t", type=str, required=True, help="目标主域名授权范围 (如 ikuai8.com)")
    parser.add_argument("--workers", "-w", type=int, default=8, help="并发下载线程数 (默认: 8)")
    parser.add_argument("--timeout", type=float, default=15.0, help="请求超时时间秒数 (默认: 15.0)")
    parser.add_argument("--insecure", action="store_true", help="允许跳过 TLS 证书强校验 (仅限内网测试)")
    parser.add_argument("--retry-failed-only", action="store_true", help="仅重试此前失败记录")
    return parser.parse_args()


def load_urls(input_path: Path) -> list[str]:
    """宽容读取 URL 清单：兼容 JSONL 对象或纯文本行"""
    urls: list[str] = []
    lines = input_path.read_text(encoding="utf-8", errors="ignore").splitlines()
    for line in lines:
        clean = line.strip()
        if not clean:
            continue
        try:
            data = json.loads(clean)
            u = data.get("url") or data.get("endpoint") or data.get("source_url")
            if u:
                urls.append(str(u))
        except Exception:
            urls.append(clean)
    return urls


def main() -> int:
    args = parse_args()

    if not args.input.is_file():
        print(f"[!] 错误: 输入清单不存在: {args.input}", file=sys.stderr)
        return 1

    urls = load_urls(args.input)
    print(f"[*] 成功加载待下载 URL: {len(urls)} 条")
    if not urls:
        print("[!] 待下载列表为空，跳过执行。")
        return 0

    downloader = JavaScriptDownloader(
        output_dir=args.output_dir,
        target=args.target,
        timeout=args.timeout,
        verify_tls=not args.insecure,
    )

    print(f"[*] 开始高并发物理存证下载 (Workers: {args.workers}, 目标: {args.target})...")
    manifest = downloader.download_batch(urls, max_workers=args.workers)

    # 存盘 Manifest
    downloader.save_manifest(manifest, args.manifest)

    print("[✓] 阶段 1 物理下载与 SHA256 存证完成:")
    print(f"    ├─ 目标请求总数: {manifest.total_requested} 个")
    print(f"    ├─ 物理新下载数: {manifest.total_success} 个")
    print(f"    ├─ 幂等跳过总数: {manifest.total_skipped} 个")
    print(f"    ├─ 下载失败总数: {manifest.total_failed} 个")
    print(f"    ├─ 物理存储目录: {args.output_dir}")
    print(f"    └─ 密码学存证账: {args.manifest}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
