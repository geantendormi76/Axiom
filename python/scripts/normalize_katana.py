#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Axiom 命令行工具：Katana 资产解构与归一化
输入 Katana 爬取的原始 jsonl 文件，拆分出目标作用域内的纯净业务 URL 与前端 JavaScript 资产清单。
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

# 确保 packages/core/src 纳入搜索路径
REPO_ROOT = Path(__file__).resolve().parents[2]
SRC_DIR = REPO_ROOT / "python" / "packages" / "core" / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from axiom.recon.katana import KatanaNormalizer


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Axiom Katana 资产归一化解构器")
    parser.add_argument("--input", "-i", type=Path, required=True, help="Katana 原始输出 jsonl 路径")
    parser.add_argument("--target", "-t", type=str, required=True, help="目标主域名作用域 (如 ikuai8.com)")
    parser.add_argument("--urls-output", type=Path, required=True, help="解构出的全量业务 URL 输出路径 (.jsonl)")
    parser.add_argument("--javascript-output", type=Path, required=True, help="解构出的前端 JavaScript 资产清单输出路径 (.jsonl)")
    return parser.parse_args()


def main() -> int:
    args = parse_args()

    if not args.input.is_file():
        print(f"[!] 错误: 输入文件不存在: {args.input}", file=sys.stderr)
        return 1

    print(f"[*] 正在从 {args.input} 归一化解构资产 (作用域: {args.target})...")
    result = KatanaNormalizer.normalize_file(args.input, args.target)

    # 写入全量业务 URLs
    args.urls_output.parent.mkdir(parents=True, exist_ok=True)
    with args.urls_output.open("w", encoding="utf-8") as f:
        for r in result.urls:
            f.write(json.dumps(r.to_dict(), ensure_ascii=False) + "\n")

    # 写入前端 JavaScript 资产表
    args.javascript_output.parent.mkdir(parents=True, exist_ok=True)
    with args.javascript_output.open("w", encoding="utf-8") as f:
        for r in result.javascript_assets:
            f.write(json.dumps(r.to_dict(), ensure_ascii=False) + "\n")

    print("[✓] Katana 资产解构完成:")
    print(f"    ├─ 原始输入总数: {result.total_raw_records} 条")
    print(f"    ├─ 越界剔除记录: {result.filtered_out_of_scope} 条")
    print(f"    ├─ 纯净业务 URL: {len(result.urls)} 条 -> {args.urls_output}")
    print(f"    └─ 前端 JS 资产: {len(result.javascript_assets)} 条 -> {args.javascript_output}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
