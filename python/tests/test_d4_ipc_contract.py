# -*- coding: utf-8 -*-
"""
Phase 3: D4 跨语言 IPC 契约加固 (Cross-Language IPC Hardening) 架构负向测试
严格遵循 RED Phase 规范：证明当前代码允许残缺任务静默降级，未能硬拦截破坏协议的任务。
"""

import io
import json
import unittest

from axiom.brain.scope import ResearchScope, RoEEnforcementGate  # noqa: F401
from axiom.recon.research_adapter import ResearchTaskAdapter
from axiom.recon.research_worker import run_worker


class D4CrossLanguageIPCContractTests(unittest.TestCase):
    """D4 跨语言 7 字段传输契约与 Worker 门禁测试套件"""

    def test_01_adapter_strictly_rejects_task_missing_mandatory_task_id(self) -> None:
        """【D4-1 契约】缺失 task_id 的任务必须抛出 ValueError，严禁静默生成空 endpoint_id"""
        invalid_task = {
            "method": "POST",
            "path": "/api/v1/orders",
            "profile": "default",
        }

        with self.assertRaises(ValueError, msg="RED: task_to_endpoint 允许缺失 task_id 的任务，违背 7 字段 IPC 契约"):
            ResearchTaskAdapter.task_to_endpoint(invalid_task)

    def test_02_adapter_strictly_rejects_task_missing_method_or_path(self) -> None:
        """【D4-2 契约】缺失或空 method/path 的任务必须抛出 ValueError，严禁静默兜底为 GET /"""
        # 场景 A: 缺失 method
        task_no_method = {
            "task_id": "task-001",
            "path": "/api/v1/users",
        }
        with self.assertRaises(ValueError, msg="RED: task_to_endpoint 在缺失 method 时静默兜底为 GET"):
            ResearchTaskAdapter.task_to_endpoint(task_no_method)

        # 场景 B: 缺失 path
        task_no_path = {
            "task_id": "task-002",
            "method": "GET",
        }
        with self.assertRaises(ValueError, msg="RED: task_to_endpoint 在缺失 path 时静默兜底为 /"):
            ResearchTaskAdapter.task_to_endpoint(task_no_path)

    def test_03_worker_strictly_fails_on_schema_invalid_task_json(self) -> None:
        """【D4-3 契约】Worker 接收到残缺任务必须返回非零退出码 (1) 并输出结构化错误"""
        invalid_task_json = json.dumps({
            "profile": "default",
            # 缺失 task_id, method, path
        })

        stdin_stream = io.StringIO(invalid_task_json)
        stdout_stream = io.StringIO()
        stderr_stream = io.StringIO()

        exit_code = run_worker(
            stdin=stdin_stream,
            stdout=stdout_stream,
            stderr=stderr_stream,
        )

        # 核心断言：残缺任务必须导致 Worker 失败退出，绝不可成功返回 0
        self.assertEqual(
            exit_code,
            1,
            "RED: run_worker 对缺少必须字段的残缺任务返回了 0 (成功)，未能拦截破坏协议的任务",
        )

        output_data = json.loads(stdout_stream.getvalue().strip())
        self.assertIn("error", output_data)

    def test_04_valid_seven_field_task_converts_with_exact_fidelity(self) -> None:
        """【D4-4 契约】合规的标准 7 字段任务无损转译为 EndpointIR"""
        valid_task = {
            "task_id": "task-valid-007",
            "endpoint_id": "POST:/api/v1/checkout",
            "coverage_id": "cov-orders-checkout",
            "hypothesis_id": "H-DESTRUCT-1",
            "profile": "destructive_confirmation",
            "method": "POST",
            "path": "/api/v1/checkout",
        }

        endpoint = ResearchTaskAdapter.task_to_endpoint(valid_task)
        self.assertEqual(endpoint.endpoint_id, "POST:/api/v1/checkout")
        self.assertEqual(endpoint.method, "POST")
        self.assertEqual(endpoint.path, "/api/v1/checkout")
