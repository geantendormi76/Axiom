# -*- coding: utf-8 -*-
"""
Axiom 前端静态 AST 提取器进程监听器 (AST Extractor Process Worker)
通过 Stdio 协议与 Rust crates/core 交互：
接收: {"target_path": "..."} 或 {"code": "..."}
输出: 标准 ResearchTask 序列化 JSON 数组
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any, List, Optional, TextIO

from axiom.ast.extractor import JSEndpointExtractor
from axiom.ast.task import ResearchTask
from axiom.recon.risk_engine import RiskEngine


def run_ast_worker(
    stdin: Optional[TextIO] = None,
    stdout: Optional[TextIO] = None,
    stderr: Optional[TextIO] = None,
    extractor: Optional[JSEndpointExtractor] = None,
) -> int:
    in_stream = stdin or sys.stdin
    out_stream = stdout or sys.stdout
    _err_stream = stderr or sys.stderr
    active_extractor = extractor or JSEndpointExtractor()

    raw_input = in_stream.read().strip()
    if not raw_input:
        err_msg = json.dumps({"error": "Empty input received on stdin"}, ensure_ascii=False)
        out_stream.write(err_msg + "\n")
        return 1

    try:
        payload = json.loads(raw_input)
    except Exception as exc:
        err_msg = json.dumps({"error": f"Invalid JSON input: {exc}"}, ensure_ascii=False)
        out_stream.write(err_msg + "\n")
        return 1

    endpoints = []
    target_path = payload.get("target_path")
    code = payload.get("code")

    try:
        if target_path:
            p = Path(target_path)
            if not p.is_file():
                err_msg = json.dumps({"error": f"Target path does not exist: {target_path}"}, ensure_ascii=False)
                out_stream.write(err_msg + "\n")
                return 1
            endpoints = active_extractor.parse_file(p)
        elif code:
            endpoints = active_extractor.parse_code(str(code))
        else:
            err_msg = json.dumps({"error": "JSON payload must contain 'target_path' or 'code'"}, ensure_ascii=False)
            out_stream.write(err_msg + "\n")
            return 1
    except Exception as exc:
        err_msg = json.dumps({"error": f"Extraction failure: {exc}"}, ensure_ascii=False)
        out_stream.write(err_msg + "\n")
        return 1

    # 1. 风险评分
    evaluated_endpoints = RiskEngine.evaluate_all(endpoints)

    # 2. 幂等去重并收敛为符合 Rust ResearchTask 强类型契约的任务字典
    seen = set()
    tasks: List[dict[str, Any]] = []

    for ep in evaluated_endpoints:
        dedup_key = (ep.method, ep.path)
        if dedup_key in seen:
            continue
        seen.add(dedup_key)
        task = ResearchTask.from_endpoint(ep)
        tasks.append(task.to_rust_task_dict())

    # 输出标准 JSON 数组
    out_stream.write(json.dumps(tasks, ensure_ascii=False) + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(run_ast_worker())
