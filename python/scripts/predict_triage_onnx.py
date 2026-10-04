#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Axiom 命令行工具：纯 ONNX 原生神经双轨推演
对齐 Invar 参数规范：--report, --raw-js, --model-dir, --output, --limit
"""

from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
SRC_DIR = REPO_ROOT / "python" / "packages" / "core" / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from axiom.ast.models import EndpointIR
from axiom.triage.neural_infer import NeuralTriageEngine


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Axiom 纯 ONNX 原生推演引擎")
    parser.add_argument("--report", type=Path, required=True, help="AST 提取报告 json 路径")
    parser.add_argument("--raw-js", type=Path, required=True, help="已下载的 JS 源码目录")
    parser.add_argument("--model-dir", type=Path, default=REPO_ROOT / "models" / "invar-intent-0.6b-v2", help="ONNX 模型目录")
    parser.add_argument("--output", type=Path, required=True, help="推演预测输出 jsonl 路径")
    parser.add_argument("--limit", type=int, default=None, help="限制推演端点数")
    return parser.parse_args()


def main() -> int:
    args = parse_args()

    if not args.report.is_file():
        print(f"[!] 错误: 未找到报告文件: {args.report}", file=sys.stderr)
        return 1

    report_data = json.loads(args.report.read_text(encoding="utf-8"))
    raw_endpoints = report_data.get("endpoints", []) if isinstance(report_data, dict) else report_data
    if args.limit:
        raw_endpoints = raw_endpoints[: args.limit]

    endpoints = [EndpointIR.from_dict(d) if isinstance(d, dict) else d for d in raw_endpoints]
    print(f"[*] 加载待推演端点: {len(endpoints)} 个...")

    engine = NeuralTriageEngine(model_dir=args.model_dir, prefer_gpu=True)
    print(f"[✓] 激活推演提供商: {engine.active_provider}")

    t_start = time.perf_counter()
    args.output.parent.mkdir(parents=True, exist_ok=True)

    with args.output.open("w", encoding="utf-8") as f:
        for idx, ep in enumerate(endpoints, 1):
            pred = engine.predict_endpoint(ep, source_root=args.raw_js)
            f.write(json.dumps(pred.to_dict(), ensure_ascii=False) + "\n")
            if idx % 50 == 0 or idx == len(endpoints):
                elapsed = time.perf_counter() - t_start
                rate = idx / elapsed if elapsed > 0 else 0
                print(f"  ├─ [{idx:>4}/{len(endpoints)}] 推演中... 均速: {rate:>5.1f} 端点/秒")

    total_time = time.perf_counter() - t_start
    print(f"[✓] 推演完成，落盘物证: {args.output} (耗时: {total_time:.2f}s)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
