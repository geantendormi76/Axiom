# -*- coding: utf-8 -*-
"""
Axiom Stage 10: run_targeted_audit 生产主控集成断点自愈与执行追踪契约测试
使用真实 LocalFixtureServer 本地套接字，断言整套脚本端到端执行、复验、确权、自愈断点与 7 大交付物落盘
"""
import json
from pathlib import Path
import sys
import tempfile
import unittest

REPO_ROOT = Path(__file__).resolve().parents[2]
SCRIPTS_DIR = REPO_ROOT / "python" / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

from fixtures.local_server_fixture import LocalFixtureServer
import run_targeted_audit


class TargetedAuditContractTests(unittest.TestCase):
    def test_01_canary_pipeline_end_to_end_on_fixture(self) -> None:
        """【金丝雀主控闭环】运行 run_targeted_audit 调度任务，完整走通至断点、追踪与报告落盘"""
        with LocalFixtureServer() as fixture:
            with tempfile.TemporaryDirectory() as tmpdir:
                tmp_path = Path(tmpdir)
                tasks_file = tmp_path / "canary_task.json"
                out_dir = tmp_path / "artifacts"

                canary_task = {
                    "task_id": "CANARY-TASK-001",
                    "coverage_id": "cov-canary-auth",
                    "attack_class": "authorization",
                    "method": "GET",
                    "path": "/ok",
                    "endpoint_id": "GET:/ok",
                    "tags": ["sensitive-route"],
                    "source_file": "server.py",
                    "line": 12,
                }
                tasks_file.write_text(json.dumps([canary_task]), encoding="utf-8")

                args = run_targeted_audit.parse_args([
                    "--tasks", str(tasks_file),
                    "--base-url", fixture.base_url,
                    "--output-dir", str(out_dir),
                    "--max-tasks", "1",
                    "--timeout", "2",
                ])

                exit_code = run_targeted_audit.run_pipeline(args)
                self.assertEqual(exit_code, 0)

                # 1. 断言 7 大交付物 100% 成功落盘
                expected_deliverables = [
                    "findings.json",
                    "sarif.json",
        "openvex.json",
                    "REPORT.md",
                    "FINDINGS-DETAIL.md",
                    "NEEDS-VALIDATION.md",
                    "coverage-summary.md",
                    "BOUNTY-SUBMISSION.md",
                ]
                for fname in expected_deliverables:
                    p = out_dir / fname
                    self.assertTrue(p.exists(), f"交付物缺失: {fname}")
                    self.assertGreater(p.stat().st_size, 0, f"交付物为空: {fname}")

                # 2. 断言 S10 核心硬化产物已原子落盘 (audit_checkpoint.json 与 execution.jsonl)
                checkpoint_path = out_dir / "audit_checkpoint.json"
                self.assertTrue(checkpoint_path.exists(), "断点文件缺失: audit_checkpoint.json")
                ckpt_data = json.loads(checkpoint_path.read_text(encoding="utf-8"))
                self.assertEqual(ckpt_data["schema_version"], "1.0.0")
                self.assertEqual(ckpt_data["completed_task_keys"], ["CANARY-TASK-001"])
                self.assertTrue(ckpt_data["plan_digest"])

                trace_path = out_dir / "execution.jsonl"
                self.assertTrue(trace_path.exists(), "微观追踪流缺失: execution.jsonl")
                trace_lines = trace_path.read_text(encoding="utf-8").strip().splitlines()
                self.assertEqual(len(trace_lines), 1)
                trace_record = json.loads(trace_lines[0])
                self.assertEqual(trace_record["task"]["task_id"], "CANARY-TASK-001")
                self.assertEqual(trace_record["execution"]["runner_status"], "completed")

    def test_02_allow_destructive_cannot_self_grant_before_transport(self) -> None:
        """【授权硬化】allow_destructive=True 不能凭自写 JSON 自行获得破坏性授权。

        断言真实 CLI（run_pipeline）在构造 HttpTransport 与任何物理
        subprocess.run 之前，就因破坏性 Fail-Closed 守卫（run_pipeline:98）
        抛出 AuthorizationPrerequisiteError。仅 mock HttpTransport 构造与物理
        subprocess 边界；不绕过被测试的守卫；example.test 仅作字符串，不解析、不出网。
        """
        from unittest import mock
        from axiom.brain.scope import AuthorizationPrerequisiteError
        from axiom.tools import curl_adapter

        with tempfile.TemporaryDirectory() as tmpdir:
            tmp_path = Path(tmpdir)
            tasks_file = tmp_path / "task.json"
            out_dir = tmp_path / "artifacts"
            rec_file = tmp_path / "destructive_canary.json"

            tasks_file.write_text(json.dumps([{
                "task_id": "DESTRUCTIVE-TASK-001",
                "coverage_id": "cov-destructive",
                "attack_class": "authorization",
                "method": "GET",
                "path": "/ok",
                "endpoint_id": "GET:/ok",
                "source_file": "server.py",
                "line": 12,
            }]), encoding="utf-8")

            # 临时（非持久、非仓库内）自写授权记录，allow_destructive=True
            rec_file.write_text(json.dumps({
                "authorization_id": "AUTH-DESTRUCTIVE-SELF-GRANT",
                "target_domain": "example.test",
                "authorized_by": "self-written-json",
                "authorized_at": "2026-01-01T00:00:00Z",
                "valid_until": "2027-01-01T00:00:00Z",
                "engagement_type": "READ_ONLY_CANARY",
                "allow_destructive": True,
            }), encoding="utf-8")

            args = run_targeted_audit.parse_args([
                "--tasks", str(tasks_file),
                "--base-url", "https://example.test/",
                "--output-dir", str(out_dir),
                "--authorization-record", str(rec_file),
                "--max-tasks", "1",
                "--timeout", "2",
            ])

            with mock.patch.object(run_targeted_audit, "HttpTransport") as http_mock, \
                 mock.patch.object(curl_adapter.subprocess, "run") as run_mock:
                with self.assertRaises(AuthorizationPrerequisiteError):
                    run_targeted_audit.run_pipeline(args)

                # 破坏性自授权守卫必须在 HttpTransport 构造之前失效
                http_mock.assert_not_called()
                # 且未进入任何物理网络 / curl 边界
                run_mock.assert_not_called()

    def test_03_production_path_invokes_handoff_boundary(self) -> None:
        """【人工审核交接】生产执行路径经 Controller/RuntimeBoundary 委托审核交接边界，
        而非旁路直连 Review Handoff Adapter（不变量 1）。

        通过 patch run_targeted_audit.CanaryController 注入 spy controller，
        捕获 build_submission_handoff_results 的内部委托调用，并委托到已接好
        review handoff capability boundary 的生产 RuntimeBoundary。
        """
        from unittest import mock
        from axiom.brain.canary_controller import CanaryController
        from axiom.brain.canary_runtime_boundary import CanaryRuntimeBoundary
        from axiom.brain.canary_submission_package_integration import (
            CanarySubmissionPackageBoundary,
        )
        from axiom.brain.canary_submission_review_handoff_integration import (
            CanarySubmissionReviewHandoffBoundary,
        )

        class _SpyController(CanaryController):
            # 类级共享列表：build_submission_handoff_results 在内部实例化 Controller，
            # 需跨实例捕获其 prepare_canary_submission_review_handoff 委托调用。
            calls = []

            def __init__(self, *args, **kwargs):
                super().__init__(*args, **kwargs)
                # 注入已接好 submission package 与 review handoff 两条 capability boundary 的
                # 生产 RuntimeBoundary，确保 prepare_canary_submission_package 与
                # prepare_canary_submission_review_handoff 委托真实生效（不伪造、不旁路父委托）。
                self._runtime_boundary = CanaryRuntimeBoundary(
                    canary_submission_package_capability_boundary=CanarySubmissionPackageBoundary(),
                    canary_submission_review_handoff_capability_boundary=CanarySubmissionReviewHandoffBoundary(),
                )

            def prepare_canary_submission_review_handoff(self, request):
                result = self._runtime_boundary.prepare_canary_submission_review_handoff(request)
                type(self).calls.append(result)
                return result

        _SpyController.calls = []

        with LocalFixtureServer() as fixture:
            with tempfile.TemporaryDirectory() as tmpdir:
                tmp_path = Path(tmpdir)
                tasks_file = tmp_path / "canary_task.json"
                out_dir = tmp_path / "artifacts"
                canary_task = {
                    "task_id": "CANARY-TASK-HANDOFF",
                    "coverage_id": "cov-canary-handoff",
                    "attack_class": "authorization",
                    "method": "GET",
                    "path": "/ok",
                    "endpoint_id": "GET:/ok",
                    "source_file": "server.py",
                    "line": 12,
                }
                tasks_file.write_text(json.dumps([canary_task]), encoding="utf-8")
                args = run_targeted_audit.parse_args([
                    "--tasks", str(tasks_file),
                    "--base-url", fixture.base_url,
                    "--output-dir", str(out_dir),
                    "--max-tasks", "1",
                    "--timeout", "2",
                ])

                with mock.patch.object(run_targeted_audit, "CanaryController", _SpyController):
                    exit_code = run_targeted_audit.run_pipeline(args)

                self.assertEqual(exit_code, 0)
                # 生产路径经 Controller 委托调用审核交接边界（非旁路直连 adapter）
                self.assertTrue(_SpyController.calls, "production path must invoke handoff via Controller")
                # 交接请求携带真实证据引用 / 端点标识（非伪造对象）
                req = _SpyController.calls[0]
                self.assertTrue(req.submission_package.evidence_id)
                self.assertEqual(req.submission_package.target_identity, "GET:/ok")
                self.assertTrue(req.submission_package.scope)
                self.assertEqual(req.submission_package.package_status, "SUBMISSION_PACKAGE_READY")
                # 合法确认发现 → 交接边界返回 HUMAN_REVIEW_REQUIRED（不伪造批准）
                self.assertEqual(req.handoff_status, "HUMAN_REVIEW_REQUIRED")
                # 草稿已落盘且非空
                bounty = out_dir / "BOUNTY-SUBMISSION.md"
                self.assertTrue(bounty.exists())
                self.assertGreater(bounty.stat().st_size, 0)
