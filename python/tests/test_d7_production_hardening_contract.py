# -*- coding: utf-8 -*-
"""
Phase 7: 生产硬化、容错自愈与发布验收 (Production Hardening & Recovery) 架构测试
严格遵循 RED Phase 规范：证明当前研究循环将 429 限流与网络断流错误归纳为 REJECTED (防守成功) 的严重真值缺陷。
"""

import json
import tempfile
import unittest
from pathlib import Path

from axiom.brain.scope import ResearchScope, RoEEnforcementGate  # noqa: F401
from axiom.ast.models import EndpointIR
from axiom.audit.checkpoint import compute_plan_digest, repair_trace_tail
from axiom.audit.trace import ExecutionTraceRecorder, sanitize
from axiom.brain.research_loop import (
    ResearchLoopConfig,
    ResearchLoopContext,
    run_research_loop,
)
from axiom.evidence.chain import EvidenceVerdict
from axiom.oracle.denial import (
    DenialCategory,
    DenialClassificationResult,
    DenialHypothesis,
    DenialLayer,
    DenialObservation,
    EvidenceGrade,
)
from axiom.tools.transport import HttpTransport, TransportResponse


class ProductionHardeningNegativeContractTests(unittest.TestCase):
    """生产级容错自愈、429限流与断点硬化契约测试"""

    def setUp(self) -> None:
        self.endpoint = EndpointIR(method="GET", path="/api/v1/profile", endpoint_id="GET:/api/v1/profile")
        self.baseline_obs = DenialObservation(status_code=403, body_preview="Forbidden")
        self.classification = DenialClassificationResult(
            primary_hypothesis=DenialHypothesis(
                hypothesis_id="H-INIT",
                layer=DenialLayer.AUTHORIZATION,
                category=DenialCategory.ACCESS_POLICY_DENIAL,
                confidence=1.0,
                evidence_grade=EvidenceGrade.GRADE_A,
            )
        )
        self.context = ResearchLoopContext(
            endpoint=self.endpoint,
            target_url="http://127.0.0.1:8080/api/v1/profile",
            baseline_observation=self.baseline_obs,
            denial_classification=self.classification,
        )

    def test_01_rate_limit_429_must_not_be_classified_as_defense_held_or_rejected(self) -> None:
        """【真理硬化 1】遇到 429 频繁限流时，最终结论必须为 RATE_LIMITED，严禁误标为 REJECTED (防守成功)"""
        class RateLimitedTransport(HttpTransport):
            def request(self, *args, **kwargs):
                return TransportResponse(
                    status_code=429,
                    text="Too Many Requests - Rate Limit Exceeded",
                    headers={"Retry-After": "60"},
                )

        config = ResearchLoopConfig(max_turns=2, max_budget=2)
        res = run_research_loop(context=self.context, config=config, transport=RateLimitedTransport())

        # 核心断言：限流属于服务资源压制，绝不是安全边界防守成功 (REJECTED)！
        self.assertEqual(
            res.final_verdict,
            EvidenceVerdict.RATE_LIMITED,
            "RED: 研究循环将 429 限流错误归结为了 REJECTED，导致系统误报防守坚固！",
        )

    def test_02_transport_failure_must_not_be_classified_as_defense_held_or_rejected(self) -> None:
        """【真理硬化 2】遇到网络断流或传输层故障时，最终结论必须为 TRANSPORT_FAILED，严禁误标为 REJECTED"""
        class BrokenWireTransport(HttpTransport):
            def request(self, *args, **kwargs):
                raise ConnectionResetError("Connection reset by peer (Physical wire severed)")

        config = ResearchLoopConfig(max_turns=2, max_budget=2)
        res = run_research_loop(context=self.context, config=config, transport=BrokenWireTransport())

        # 核心断言：物理断网不能谎报为目标安全！
        self.assertEqual(
            res.final_verdict,
            EvidenceVerdict.TRANSPORT_FAILED,
            "RED: 研究循环将物理断流故障归结为了 REJECTED，违背了白皮书异常单射铁律！",
        )

    def test_03_torn_trace_tail_repair_restores_clean_state_for_appending(self) -> None:
        """【自愈硬化 3】撕裂日志修复：异常中断遗留的半截破损 JSON 行必须被原子切除，恢复安全 append"""
        with tempfile.TemporaryDirectory() as tmpdir:
            trace_path = Path(tmpdir) / "execution.jsonl"
            # 写入一条完整行 + 一条损坏撕裂的半截行 (模拟 SIGKILL)
            complete_line = json.dumps({"schema_version": "1.0.0", "run_id": "RUN-01", "task": {"index": 1}}) + "\n"
            torn_fragment = '{"schema_version": "1.0.0", "run_id": "RUN-01", "task": {"index": 2' # 未闭合撕裂
            trace_path.write_bytes(complete_line.encode("utf-8") + torn_fragment.encode("utf-8"))

            # 执行自愈修复
            was_repaired = repair_trace_tail(trace_path)
            self.assertTrue(was_repaired)

            # 验证损坏残片被截断，且能正常开启 append 写入
            recorder = ExecutionTraceRecorder(
                run_id="RUN-01",
                output_path=trace_path,
                total_tasks=2,
                llm_enabled=False,
                append=True,
            )
            recorder.close()

            lines = trace_path.read_text(encoding="utf-8").strip().splitlines()
            self.assertEqual(len(lines), 1)

    def test_04_plan_digest_tamper_rejection_on_resume(self) -> None:
        """【防漂移硬化 4】计划防漂移：任务清单与选项的微小变动均导致 plan_digest 彻底不匹配"""
        tasks_base = [{"task_id": "task-01", "method": "GET", "path": "/api/users"}]
        options_base = {"max_tasks": 10, "timeout": 5}
        digest_base = compute_plan_digest(tasks_base, options_base)

        # 篡改场景 A: 修改了任务路径
        tasks_tampered = [{"task_id": "task-01", "method": "GET", "path": "/api/admin"}]
        digest_tampered = compute_plan_digest(tasks_tampered, options_base)
        self.assertNotEqual(digest_base, digest_tampered)

        # 篡改场景 B: 修改了运行选项
        options_tampered = {"max_tasks": 10, "timeout": 10}
        digest_opt_tampered = compute_plan_digest(tasks_base, options_tampered)
        self.assertNotEqual(digest_base, digest_opt_tampered)

    def test_05_sanitizer_eradicates_credentials_and_bearer_tokens(self) -> None:
        """【脱敏硬化 5】安全纯度断言：审计记录器必须彻底抹除 Bearer、JWT 与敏感键"""
        raw_payload = {
            "Authorization": "Bearer secret_api_token_1234567890",
            "Cookie": "session_id=super_sensitive_cookie_value",
            "normal_data": "public_text",
            "nested": {
                "token": "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.payload.sig1234567890123456",
            },
        }

        sanitized = sanitize(raw_payload)
        self.assertEqual(sanitized["Authorization"], "<REDACTED>")
        self.assertEqual(sanitized["Cookie"], "<REDACTED>")
        self.assertEqual(sanitized["normal_data"], "public_text")
        self.assertEqual(sanitized["nested"]["token"], "<REDACTED>")
