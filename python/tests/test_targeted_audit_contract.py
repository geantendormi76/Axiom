# -*- coding: utf-8 -*-
"""
Axiom Stage 10: run_targeted_audit 生产主控集成断点自愈与执行追踪契约测试
使用真实 LocalFixtureServer 本地套接字，断言整套脚本端到端执行、复验、确权、自愈断点与 7 大交付物落盘
"""
import dataclasses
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
from axiom.findings.models import FindingRecord, Verdict
from axiom.oracle.invariant import InvariantEvaluation
from axiom.verifier.fresh_verifier import FreshVerificationResult
from axiom.brain.canary_runtime_evidence_integration import (
    CanaryRuntimeEvidence,
    RUNTIME_EVIDENCE_READY,
)
from axiom.reporting.projector import ReportProjector


def _make_task_finding(fingerprint="fp-task-ok"):
    """构造一条合法 CONFIRMED 发现（Task 28 生产交接测试输入）。

    evidence_refs[0] / endpoint_refs[0] / target_scope 构成同一 Finding 的真实
    Canary 证据上下文：build_submission_handoff_results 据此构造 CanaryRuntimeEvidence，
    target_identity = endpoint_refs[0]（非从 reproduced_curl 猜测）。
    """
    return FindingRecord(
        finding_id="FINDING-TASK-OK",
        verdict=Verdict.CONFIRMED,
        fingerprint=fingerprint,
        title="Access Control Bypass on GET:/ok",
        description="Independent fresh verification reproduced the bypass.",
        endpoint_refs=["GET:/ok"],
        evidence_refs=["EV-TASK-OK"],
    )


def _make_valid_fresh_result():
    """构造一条合法 FreshVerificationResult（is_reproduced=True，不变量被击穿）。

    满足 Task 28 FreshEvidenceConfirmation 全部放行条件：is_reproduced=True、
    content_hash 非空、invariant_evaluation.status == "vulnerable"。
    """
    return FreshVerificationResult(
        is_reproduced=True,
        status_code=200,
        raw_bytes=b'{"status":"ok"}',
        content_hash="sha256:deadbeef",
        invariant_evaluation=InvariantEvaluation(
            invariant_type="auth_boundary",
            status="vulnerable",
            rationale="Independent fresh verification reproduced the bypass on the same target.",
        ),
        latency_ms=12.3,
        verifier_id="fresh-verifier-prime",
        reproduced_curl="curl -s -i -X GET 'http://127.0.0.1:1/ok'",
        sandbox_id="sandbox-xyz",
        principal_id="principal-xyz",
        session_fingerprint="session-fp-xyz",
        credential_epoch=1,
        error_message=None,
    )


def _make_runtime_evidence(target_identity="GET:/ok", scope="tenant_isolation"):
    """构造一条同靶点 RUNTIME_EVIDENCE_READY 真实 Canary 物证（边界单测 / 直接断言用）。
    """
    return CanaryRuntimeEvidence(
        evidence_id="EV-TASK-OK",
        target_identity=target_identity,
        scope=scope,
        evidence_status=RUNTIME_EVIDENCE_READY,
        response_body_hash="sha256:deadbeef",
        content_type="application/json",
        endpoint_ref="GET:/ok",
        response_size_bytes=21,
        captured_at="2026-01-01T00:00:00Z",
        runtime_receipt="RECEIPT-TASK-OK",
    )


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

                # 1b.【Gap 2 纵深 · 运行级血缘】BOUNTY-SUBMISSION.md 须属于本次运行
                #     （run_id 由本次 run_pipeline() 真实产出并嵌入文档），证明主契约
                #     触及的 bounty 包是本次运行的真实输出，而非遗留/重复运行文件。
                findings_path = out_dir / "findings.json"
                findings_data = json.loads(findings_path.read_text(encoding="utf-8"))
                run_id = findings_data.get("run_id") if isinstance(findings_data, dict) else None
                self.assertTrue(run_id, "findings.json 缺失 run_id（无法建立运行级关联）")
                bounty_md = (out_dir / "BOUNTY-SUBMISSION.md").read_text(encoding="utf-8")
                self.assertIn(run_id, bounty_md,
                              "BOUNTY-SUBMISSION.md 未包含本次运行的 run_id（可能是遗留文件）")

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

            # 临时（非持久、非仓库内）自写授权记录，allow_destructive=True。
            # 已补齐正式契约全部必填字段，使加载器通过（Fail-Closed 不在此处触发），
            # 从而让破坏性守卫在构造 Scope/Transport 之前抛出 AuthorizationPrerequisiteError。
            rec_file.write_text(json.dumps({
                "authorization_id": "AUTH-DESTRUCTIVE-SELF-GRANT",
                "target_domain": "example.test",
                "authorized_by": "self-written-json",
                "approved_by": "self-written-json",
                "approved_at": "2025-12-01T00:00:00Z",
                "approval_reference": "AUDIT-REF-DESTRUCTIVE-SELF-GRANT",
                "scope_statement": "GET/HEAD on example.test",
                "authorized_at": "2026-01-01T00:00:00Z",
                "valid_until": "2027-01-01T00:00:00Z",
                "engagement_type": "READ_ONLY_CANARY",
                "allow_destructive": True,
                "operator_identity": {
                    "human_operator_id": "self-written-json",
                    "role": "canary_operator",
                    "tenant_id": "tenant-anon",
                },
                "allowed_methods": ["GET", "HEAD"],
                "excluded_paths": [],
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

    def test_03_production_path_ready_result_via_build_handoff(self) -> None:
        """【契约 3】生产入口（build_submission_handoff_results）正向：
        合法 FreshVerificationResult + 同靶点 Canary 物证 → SUBMISSION_PREPARATION_READY。

        经真实 RuntimeBoundary 委托链（11-K -> 11-L -> 11-M -> 11-N），
        断言实际 Preparation / 交接结果（不伪造 READY）。
        """
        finding = _make_task_finding()
        fresh_result = _make_valid_fresh_result()
        fresh_results = {finding.fingerprint: fresh_result}

        handoff = run_targeted_audit.build_submission_handoff_results(
            findings=[finding],
            target_scope="tenant_isolation",
            fresh_results=fresh_results,
        )

        # 真实委托链产出实际 Preparation 结果（非伪造 READY）
        self.assertIn(finding.fingerprint, handoff)
        self.assertEqual(
            handoff[finding.fingerprint]["preparation_result"].preparation_status,
            "SUBMISSION_PREPARATION_READY",
        )
        self.assertEqual(
            handoff[finding.fingerprint]["confirmation"].confirmation_status,
            "FRESH_CONFIRMATION_READY",
        )
        # 交接结果由真实 11-N 边界产出，携带真实证据身份与范围（同靶点穿透）；
        # READY 包经人工审核交接边界返回 HUMAN_REVIEW_REQUIRED（不自动批准、不伪造）。
        resolved = ReportProjector._resolve_handoff_result(
            handoff[finding.fingerprint]
        )
        self.assertEqual(resolved.handoff_status, "HUMAN_REVIEW_REQUIRED")
        self.assertEqual(resolved.target_identity, "GET:/ok")
        self.assertEqual(resolved.scope, "tenant_isolation")
        self.assertEqual(resolved.evidence_id, "EV-TASK-OK")

    def test_04_production_path_block_when_fresh_missing(self) -> None:
        """【契约 4】生产入口反向：FreshConfirmation 缺失（fresh_results 空）→ BLOCK，
        真实委托链无法越过 11-M 生成 READY Preparation Result。
        """
        finding = _make_task_finding()

        handoff = run_targeted_audit.build_submission_handoff_results(
            findings=[finding],
            target_scope="tenant_isolation",
            fresh_results={},  # FreshConfirmation 缺失
        )

        # 11-M 硬门控 BLOCK → 该 Finding 被跳过，不进入交接（不生成 READY Package）
        self.assertNotIn(finding.fingerprint, handoff)

    def test_05_production_path_block_when_not_reproduced(self) -> None:
        """【契约 5】生产入口反向：is_reproduced=False → BLOCK。
        """
        finding = _make_task_finding()
        fresh_result = dataclasses.replace(
            _make_valid_fresh_result(), is_reproduced=False
        )  # 独立复核未复现
        fresh_results = {finding.fingerprint: fresh_result}

        handoff = run_targeted_audit.build_submission_handoff_results(
            findings=[finding],
            target_scope="tenant_isolation",
            fresh_results=fresh_results,
        )

        self.assertNotIn(finding.fingerprint, handoff)

    def test_07_end_to_end_reproduced_finding_produces_traceable_bounty_package(self) -> None:
        """【Gap 2 护栏 · 成功分支】真实 run_pipeline 复现成功 → confirmed finding +
        含真实 evidence_refs（可追溯）的 BOUNTY-SUBMISSION.md。

        全程经生产入口 run_pipeline()（非边界单元测试），对离线 LocalFixtureServer 的 /ok
        （确定性复现端点，源码确认）执行完整链路：研究循环 → verify_candidate_poc()
        → IndependentVerifier(双盲) → PromotionGate → CONFIRMED → BountyEligibilityGate
        → build_submission_handoff_results → ReportProjector 渲染 BOUNTY-SUBMISSION.md。
        """
        with LocalFixtureServer() as fixture:
            with tempfile.TemporaryDirectory() as tmpdir:
                tmp_path = Path(tmpdir)
                tasks_file = tmp_path / "task.json"
                out_dir = tmp_path / "artifacts"

                canary_task = {
                    "task_id": "GAP2-SUCCESS-001",
                    "coverage_id": "cov-gap2-success",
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
                    "--timeout", "3",
                ])

                exit_code = run_targeted_audit.run_pipeline(args)
                self.assertEqual(exit_code, 0)

                # 1. findings.json 存在一条真实确认发现，evidence_refs 非空且来自真实执行
                findings_path = out_dir / "findings.json"
                self.assertTrue(findings_path.exists(), "findings.json 缺失")
                findings_data = json.loads(findings_path.read_text(encoding="utf-8"))
                findings = (
                    findings_data.get("findings", []) if isinstance(findings_data, dict) else findings_data
                )
                confirmed = [
                    f for f in findings if str(f.get("verdict", "")).lower() == "confirmed"
                ]
                self.assertTrue(confirmed, "成功分支未产生 CONFIRMED finding")
                ev_refs = confirmed[0].get("evidence_refs") or []
                self.assertGreater(len(ev_refs), 0,
                                   "confirmed finding 的 evidence_refs 为空（非真实执行证据）")

                # 2. BOUNTY-SUBMISSION.md 由生产路径生成且非空
                bounty_path = out_dir / "BOUNTY-SUBMISSION.md"
                self.assertTrue(bounty_path.exists(), "BOUNTY-SUBMISSION.md 缺失")
                self.assertGreater(bounty_path.stat().st_size, 0, "BOUNTY-SUBMISSION.md 为空")

                # 3. 文档内容可追溯至上述确认 finding 的真实 evidence_refs（非仅标题/文件存在）
                md_content = bounty_path.read_text(encoding="utf-8")

                # 3b. 运行级关联护栏（Gap 2 · 非遗留文件）：
                #     findings.json 的 run_id 由本次 run_pipeline() 真实产出，
                #     须嵌入 BOUNTY-SUBMISSION.md，证明提交包对应本次运行而非遗留/重复运行文件。
                run_id = findings_data.get("run_id") if isinstance(findings_data, dict) else None
                self.assertTrue(run_id, "findings.json 缺失 run_id（无法建立运行级关联）")
                self.assertIn(run_id, md_content,
                              "BOUNTY-SUBMISSION.md 未包含本次运行的 run_id（可能是遗留文件）")
                for ref in ev_refs:
                    self.assertIn(ref, md_content,
                                  f"BOUNTY-SUBMISSION.md 未包含 confirmed finding 的真实 evidence_refs: {ref}")
                # 可追溯性补充：文档含该 confirmed finding 的真实端点身份
                self.assertTrue(
                    any(ep in md_content for ep in (confirmed[0].get("endpoint_refs") or [])),
                    "BOUNTY-SUBMISSION.md 未包含 confirmed finding 的真实端点身份",
                )
                # 4. PoC 与源 Finding 真实一致（非占位、非测试硬编码假数据）
                real_poc = confirmed[0].get("poc_code") or ""
                self.assertTrue(real_poc, "源 confirmed finding 的 poc_code 为空（非真实 PoC）")
                self.assertIn(real_poc, md_content,
                              "BOUNTY-SUBMISSION.md 的 PoC 与源 Finding 真实 PoC 不一致")
                # 5. Program Trace 与源 Finding 真实 trace 对应，不再显示 (none)
                real_trace = confirmed[0].get("trace") or []
                self.assertTrue(real_trace, "源 confirmed finding 的 trace 为空（非真实 trace）")
                self.assertNotIn("Program Trace: (none)", md_content,
                                 "BOUNTY-SUBMISSION.md 仍显示 Program Trace: (none)")
                for step in real_trace:
                    self.assertIn(f"{step.get('file_path')}:{step.get('line')}", md_content,
                                  "BOUNTY-SUBMISSION.md 的 Program Trace 与源 Finding trace "
                                  "（file_path:line）不对应")
                # 6. 漏洞身份与技术内容来自真实 finding（非占位标题/根因）
                self.assertIn(confirmed[0].get("title", ""), md_content,
                              "BOUNTY-SUBMISSION.md 未包含 confirmed finding 的真实标题")
                self.assertNotIn("Canary Submission Package for", md_content,
                                 "BOUNTY-SUBMISSION.md 仍使用占位标题（真实 finding 未传播）")
                real_root_cause = confirmed[0].get("root_cause") or ""
                self.assertTrue(real_root_cause, "源 confirmed finding 的 root_cause 为空")
                self.assertIn(real_root_cause, md_content,
                              "BOUNTY-SUBMISSION.md 未包含 confirmed finding 的真实根因")

    def test_08_end_to_end_not_reproduced_produces_no_bounty_draft(self) -> None:
        """【Gap 2 护栏 · 失败分支】真实 run_pipeline 未复现 → 无 confirmed finding，
        BOUNTY-SUBMISSION.md 不渲染任何提交草稿（Fail-Closed，不伪造）。

        对离线 LocalFixtureServer 的 /forbidden（源码确认 403 = 边界守住、不复现）执行完整
        run_pipeline() 链路，断言：无 confirmed finding；BOUNTY-SUBMISSION.md 不含任何
        confirmed finding 草稿 / 真实 evidence_refs，仅输出零发现文案。
        """
        with LocalFixtureServer() as fixture:
            with tempfile.TemporaryDirectory() as tmpdir:
                tmp_path = Path(tmpdir)
                tasks_file = tmp_path / "task.json"
                out_dir = tmp_path / "artifacts"

                canary_task = {
                    "task_id": "GAP2-FAILURE-001",
                    "coverage_id": "cov-gap2-failure",
                    "attack_class": "authorization",
                    "method": "GET",
                    "path": "/forbidden",
                    "endpoint_id": "GET:/forbidden",
                    "source_file": "server.py",
                    "line": 12,
                }
                tasks_file.write_text(json.dumps([canary_task]), encoding="utf-8")

                args = run_targeted_audit.parse_args([
                    "--tasks", str(tasks_file),
                    "--base-url", fixture.base_url,
                    "--output-dir", str(out_dir),
                    "--max-tasks", "1",
                    "--timeout", "3",
                ])

                exit_code = run_targeted_audit.run_pipeline(args)
                self.assertEqual(exit_code, 0)

                # 1. findings.json 无 confirmed finding（未复现 → 不晋级、不伪造）
                findings_path = out_dir / "findings.json"
                self.assertTrue(findings_path.exists(), "findings.json 缺失")
                findings_data = json.loads(findings_path.read_text(encoding="utf-8"))
                findings = (
                    findings_data.get("findings", []) if isinstance(findings_data, dict) else findings_data
                )
                confirmed = [
                    f for f in findings if str(f.get("verdict", "")).lower() == "confirmed"
                ]
                self.assertEqual(confirmed, [],
                                 "失败分支不应产生 CONFIRMED finding（不得伪造晋级状态）")

                # 2. BOUNTY-SUBMISSION.md 存在但不渲染任何 confirmed finding 草稿 / evidence_refs
                bounty_path = out_dir / "BOUNTY-SUBMISSION.md"
                self.assertTrue(bounty_path.exists(), "BOUNTY-SUBMISSION.md 缺失")
                md_content = bounty_path.read_text(encoding="utf-8")

                # 2b. 运行级关联护栏（Gap 2 · 非遗留文件）：
                #     未复现路径的 BOUNTY 文档也须属于本次运行（run_id 嵌入），
                #     证明其为本次 run_pipeline() 的真实 Fail-Closed 输出，而非遗留草稿。
                run_id = findings_data.get("run_id") if isinstance(findings_data, dict) else None
                self.assertTrue(run_id, "findings.json 缺失 run_id（无法建立运行级关联）")
                self.assertIn(run_id, md_content,
                              "未复现路径 BOUNTY-SUBMISSION.md 未包含本次运行的 run_id（可能是遗留文件）")
                # 不得出现任何 confirmed finding 草稿
                self.assertNotIn("Finding #1", md_content,
                                 "失败分支不应渲染任何 confirmed finding 提交草稿")
                # Fail-Closed 伪策略：输出零发现文案，不含真实 evidence_refs 链
                self.assertIn("No promotable vulnerabilities", md_content,
                              "失败分支应输出零发现文案（Fail-Closed 伪策略）")

    def test_10_end_to_end_executor_missing_blocks_safely(self) -> None:
        """【执行器缺失端到端护栏】真实 run_pipeline 执行器缺失 (verifier=None) →
        不崩溃、不伪造 CONFIRMED，按契约安全阻断（Fail-Closed）。

        对本地套接字 LocalFixtureServer 的 /ok（源码确认可复现）执行完整 run_pipeline()，
        但将 FreshSandboxVerifier 注入为 None（模拟执行器缺失）。断言：
        1. 退出码 0（不崩溃；此前 findings.append(None) 会触发 checkpoint.to_dict()
           的 AttributeError，导致 run_pipeline 在断点落盘时崩溃）；
        2. findings.json 无 CONFIRMED finding（阻断状态不得被下游解释为验证成功）；
        3. BOUNTY-SUBMISSION.md 不渲染任何 confirmed finding 草稿。
        """
        from unittest import mock
        with LocalFixtureServer() as fixture:
            with tempfile.TemporaryDirectory() as tmpdir:
                tmp_path = Path(tmpdir)
                tasks_file = tmp_path / "task.json"
                out_dir = tmp_path / "artifacts"
                canary_task = {
                    "task_id": "EXEC-MISSING-001",
                    "coverage_id": "cov-exec-missing",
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
                    "--timeout", "3",
                ])
                with mock.patch.object(run_targeted_audit, "FreshSandboxVerifier", return_value=None):
                    exit_code = run_targeted_audit.run_pipeline(args)
                self.assertEqual(exit_code, 0,
                                 "执行器缺失不应导致 run_pipeline 崩溃（断点落盘 AttributeError）")

                findings_path = out_dir / "findings.json"
                self.assertTrue(findings_path.exists(), "findings.json 缺失")
                findings_data = json.loads(findings_path.read_text(encoding="utf-8"))
                findings = (
                    findings_data.get("findings", []) if isinstance(findings_data, dict) else findings_data
                )
                confirmed = [
                    f for f in findings if str(f.get("verdict", "")).lower() == "confirmed"
                ]
                self.assertEqual(confirmed, [],
                                 "执行器缺失不应产生 CONFIRMED finding（不得伪造晋级）")

                bounty_path = out_dir / "BOUNTY-SUBMISSION.md"
                self.assertTrue(bounty_path.exists(), "BOUNTY-SUBMISSION.md 缺失")
                md_content = bounty_path.read_text(encoding="utf-8")
                self.assertNotIn("Finding #1", md_content,
                                 "执行器缺失不应渲染任何 confirmed finding 提交草稿")

    def test_09_end_to_end_with_real_authorization_record_consumes_record(self) -> None:
        """【实战就绪护栏 · 真实授权记录路径】
        经 --authorization-record 传入人类签署的法定授权记录（READ_ONLY_CANARY，
        allowed_methods 为 GET/HEAD 子集，必填字段齐全），对 LocalFixtureServer 的
        /ok 执行完整 run_pipeline() 链路。断言：记录被消费、复现端点产出 confirmed
        finding（含真实 evidence_refs）与可追溯的 BOUNTY-SUBMISSION.md。

        目的：证明"真实目标 + 合法双盲 authorization record"实战路径被正确接线，
        为 Task 36 首次完整授权实战运行建立可验证护栏；不触碰任何已冻结 gate/边界。
        """
        with LocalFixtureServer() as fixture:
            with tempfile.TemporaryDirectory() as tmpdir:
                tmp_path = Path(tmpdir)
                tasks_file = tmp_path / "task.json"
                out_dir = tmp_path / "artifacts"
                auth_file = tmp_path / "auth_record.json"

                # 法定授权记录（对标 CANARY-AUTHORIZATION-CONTRACT.md 必填字段）
                auth_record = {
                    "authorization_id": "AUTH-REAL-RUN-001",
                    "target_domain": "example-bounty-target.com",
                    "authorized_by": "human-operator",
                    "authorized_at": "2026-01-01T00:00:00+00:00",
                    "valid_until": "2027-01-01T00:00:00+00:00",
                    "engagement_type": "READ_ONLY_CANARY",
                    "allow_destructive": False,
                    "operator_identity": {"human_operator_id": "OP-001", "role": "security-researcher", "tenant_id": "tenant-isolation"},
                    "allowed_methods": ["GET", "HEAD"],
                    "approved_by": "human-operator",
                    "approved_at": "2026-01-01T00:00:00+00:00",
                    "approval_reference": "REF-2026-001",
                    "scope_statement": "Read-only canary testing on authorized production host",
                }
                auth_file.write_text(json.dumps(auth_record), encoding="utf-8")

                canary_task = {
                    "task_id": "REALRUN-001",
                    "coverage_id": "cov-realrun",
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
                    "--authorization-record", str(auth_file),
                    "--output-dir", str(out_dir),
                    "--max-tasks", "1",
                    "--timeout", "3",
                ])

                exit_code = run_targeted_audit.run_pipeline(args)
                self.assertEqual(exit_code, 0)

                # 1. 记录被消费：复现端点产出 confirmed finding，evidence_refs 来自真实执行
                findings_path = out_dir / "findings.json"
                findings_data = json.loads(findings_path.read_text(encoding="utf-8"))
                findings = (
                    findings_data.get("findings", []) if isinstance(findings_data, dict) else findings_data
                )
                confirmed = [
                    f for f in findings if str(f.get("verdict", "")).lower() == "confirmed"
                ]
                self.assertTrue(confirmed, "真实授权路径未产生 CONFIRMED finding")
                ev_refs = confirmed[0].get("evidence_refs") or []
                self.assertGreater(len(ev_refs), 0,
                                   "evidence_refs 为空（非真实执行证据）")

                # 2. BOUNTY-SUBMISSION.md 由真实授权路径生成且非空
                bounty_path = out_dir / "BOUNTY-SUBMISSION.md"
                self.assertTrue(bounty_path.exists(), "BOUNTY-SUBMISSION.md 缺失")
                self.assertGreater(bounty_path.stat().st_size, 0, "BOUNTY-SUBMISSION.md 为空")

                # 3. 运行级血缘：run_id 非遗留（本次真实运行的输出）
                run_id = findings_data.get("run_id") if isinstance(findings_data, dict) else None
                self.assertTrue(run_id, "findings.json 缺失 run_id")
                self.assertIn(run_id, bounty_path.read_text(encoding="utf-8"),
                              "BOUNTY-SUBMISSION.md 未包含本次运行的 run_id（可能是遗留文件）")

    def test_06_production_path_block_when_invariant_not_vulnerable(self) -> None:
        """【契约 6】生产入口反向：invariant_evaluation.status != vulnerable → BLOCK。
        """
        finding = _make_task_finding()
        fresh_result = dataclasses.replace(
            _make_valid_fresh_result(),
            invariant_evaluation=InvariantEvaluation(
                invariant_type="auth_boundary",
                status="confirmed",  # 底线守住，未击穿
                rationale="Independent fresh verification confirmed the defense holds.",
            ),
        )
        fresh_results = {finding.fingerprint: fresh_result}

        handoff = run_targeted_audit.build_submission_handoff_results(
            findings=[finding],
            target_scope="tenant_isolation",
            fresh_results=fresh_results,
        )

        self.assertNotIn(finding.fingerprint, handoff)
