# -*- coding: utf-8 -*-
"""
Axiom 跨语言研究工作者主进程监听器 (Research Worker Process Runner)
通过 POSIX 标准输入输出 (Stdio) 与 Rust crates/core 交互：
接收: ResearchTask JSON 对象或数组
输出: ResearchResult JSON 对象或数组
"""
from __future__ import annotations

import json
import sys
from typing import Optional, TextIO, Any

from axiom.recon.research_adapter import ResearchTaskAdapter


def run_worker(
    stdin: Optional[TextIO] = None,
    stdout: Optional[TextIO] = None,
    stderr: Optional[TextIO] = None,
    executor: Optional[Any] = None,
    base_url: Optional[str] = None,
) -> int:
    in_stream = stdin or sys.stdin
    out_stream = stdout or sys.stdout
    _err_stream = stderr or sys.stderr

    raw_input = in_stream.read().strip()
    if not raw_input:
        error_resp = {"error": "Empty input received on stdin"}
        out_stream.write(json.dumps(error_resp, ensure_ascii=False) + "\n")
        out_stream.flush()
        return 1

    try:
        task_payload = json.loads(raw_input)
        if not isinstance(task_payload, (dict, list)):
            raise ValueError("Task payload must be a JSON object or array")
    except Exception as exc:
        error_resp = {"error": f"Invalid JSON input: {str(exc)}"}
        out_stream.write(json.dumps(error_resp, ensure_ascii=False) + "\n")
        out_stream.flush()
        return 1

    try:
        if isinstance(task_payload, list):
            results = ResearchTaskAdapter.execute_batch(
                tasks=task_payload,
                executor=executor,
                base_url=base_url,
            )
            out_stream.write(json.dumps(results, ensure_ascii=False) + "\n")
        else:
            result_dict = ResearchTaskAdapter.execute_task(
                task=task_payload,
                executor=executor,
                base_url=base_url,
            )
            out_stream.write(json.dumps(result_dict, ensure_ascii=False) + "\n")

        out_stream.flush()
        return 0
    except Exception as exc:
        error_resp = {"error": f"Execution failure: {str(exc)}"}
        out_stream.write(json.dumps(error_resp, ensure_ascii=False) + "\n")
        out_stream.flush()
        return 1


if __name__ == "__main__":
    sys.exit(run_worker())
