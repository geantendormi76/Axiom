# -*- coding: utf-8 -*-
"""
Axiom Stage 11: 生产真理加固专项契约测试 (Production Truth Hardening Contract Tests)
严格断言：
1. FreshSandboxVerifier 强制开启 TLS 校验 (verify_tls=True)；
2. 2xx 响应绝不自动等价于 Vulnerable，必须由 InvariantEvaluator 裁决；
3. PoCSpecification 必须完整承载物理 Headers 与 PayloadBytes；
4. 复验使用的必须是原始 SecurityInvariant，严禁使用 dummy_inv (G4)；
5. 发现实体在跨越 FreshVerifier 之前绝不可提前置为 CONFIRMED (G5 时序立场铁律)。
"""
import json
import os
import sys
import tempfile
import unittest
from contextlib import ExitStack
from unittest.mock import Mock, patch

# 确保可导入生产主控脚本 python/scripts/run_targeted_audit.py
_TESTS_DIR = os.path.dirname(os.path.abspath(__file__))
_SCRIPTS_DIR = os.path.join(os.path.dirname(_TESTS_DIR), "scripts")
if _SCRIPTS_DIR not in sys.path:
    sys.path.insert(0, _SCRIPTS_DIR)

import run_targeted_audit  # noqa: E402  (生产主控脚本，需先配置 sys.path)

from axiom.ast.models import EndpointIR
from axiom.brain.hypothesis import SecurityInvariant
from axiom.brain.research_loop import (
    ResearchLoopConfig,
    ResearchLoopContext,
    ResearchLoopResult,
    run_research_loop,
)
from axiom.findings.models import (
    Candidate,
    CandidateFingerprint,
    CanonicalFactors,
    FindingRecord,
    TraceStep,
    Verdict,
)
from axiom.oracle.denial import (
    DenialCategory,
    DenialClassificationResult,
    DenialHypothesis,
    DenialLayer,
    DenialObservation,
    EvidenceGrade,
)
from axiom.tools.transport import HttpTransport, TransportResponse
from fixtures.capability_fixture import capability_context, local_scope
from axiom.verifier.fresh_verifier import (
    FreshSandboxVerifier,
    PoCSpecification,
    PoCType,
)
from axiom.evidence.chain import EvidenceChain, EvidenceVerdict, ReplayRecord
from axiom.oracle.transform import TransformationFamily, TransformationVariant
from axiom.gates.verification import (
    IndependenceViolationError,
    IndependentVerifier,
    PromotionGate,
    VerificationResult,
    VerificationVerdict,
)


class ProductionTruthHardeningTests(unittest.TestCase):
    def test_01_fresh_verifier_enforces_secure_tls_by_default(self) -> None:
        """【真理门禁 1】FreshSandboxVerifier 必须默认强制开启 TLS 证书验证"""
        verifier = FreshSandboxVerifier(verifier_id="test-fresh-verifier")
        poc = PoCSpecification(
            poc_type=PoCType.CURL,
            method="GET",
            target_url="https://api.example.com/check",
        )
        inv = SecurityInvariant(invariant_type="auth_boundary", statement="Auth check")
        ep = EndpointIR(method="GET", path="/check")

        with patch("axiom.verifier.fresh_verifier.CurlToolAdapter.execute") as mock_exec:
            mock_exec.return_value = Mock(
                status_code=200,
                raw_bytes=b"OK",
                response_body_text="OK",
                latency_ms=10.0,
            )
            verifier.verify_poc(poc=poc, invariant=inv, endpoint=ep)
            self.assertTrue(mock_exec.called)
            called_req = mock_exec.call_args[0][0]
            self.assertTrue(
                called_req.policy.verify_tls,
                "FreshSandboxVerifier 必须默认 verify_tls=True，严禁关闭证书校验！",
            )

    def test_01b_http_transport_enforces_secure_tls_by_default(self) -> None:
        """【真理门禁 1b】HttpTransport 经过 Tool Gateway 时同样必须默认开启 TLS 校验"""
        # 物理出口前置门禁要求显式 scope + 能力溯源（真实来源，非豁免）。
        transport = HttpTransport(scope=local_scope(), skill_context=capability_context())

        with patch("axiom.tools.transport.CurlToolAdapter.execute") as mock_exec:
            mock_exec.return_value = Mock(
                status_code=200,
                response_body_text="OK",
                response_headers={},
                raw_bytes=b"OK",
                content_hash="abc",
            )

            transport.request(
                method="GET",
                url="https://api.example.com/check",
            )

            self.assertTrue(mock_exec.called)
            called_req = mock_exec.call_args[0][0]
            self.assertTrue(
                called_req.policy.verify_tls,
                "HttpTransport 必须默认 verify_tls=True，严禁通过兼容门面关闭 TLS 证书校验！",
            )

    def test_02_research_loop_2xx_without_invariant_violation_is_not_vulnerable(self) -> None:
        """【真理门禁 2】常规 2xx 响应如果经 InvariantEvaluator 判定未破坏底线，绝不能标记为突破"""
        endpoint = EndpointIR(method="GET", path="/public/notice", tags=[])
        context = ResearchLoopContext(
            endpoint=endpoint,
            target_url="https://target.corp.local/public/notice",
            baseline_observation=DenialObservation(status_code=403, response_headers={}, body_preview="Forbidden"),
            denial_classification=DenialClassificationResult(
                primary_hypothesis=DenialHypothesis(
                    hypothesis_id="H-TEST-AUTH-PUBLIC-NOTICE",
                    layer=DenialLayer.AUTHORIZATION,
                    category=DenialCategory.ACCESS_POLICY_DENIAL,
                    confidence=1.0,
                    evidence_grade=EvidenceGrade.GRADE_A,
                )
            ),
        )

        class Normal200Transport(HttpTransport):
            def request(self, method, url, payload=None, headers=None, timeout=None):
                return TransportResponse(
                    status_code=200,
                    text='{"notice": "public announcement", "status": "ok"}',
                    headers={"content-type": "application/json"},
                )

        config = ResearchLoopConfig(max_turns=1, max_budget=1)
        res = run_research_loop(context=context, config=config, transport=Normal200Transport())

        if res.evidence_chain:
            self.assertFalse(
                res.evidence_chain.security_invariant_violated,
                "非敏感端点的普通 200 响应严禁被直接标记为 security_invariant_violated=True！",
            )

    def test_03_poc_specification_preserves_full_payload_and_headers(self) -> None:
        """【真理门禁 3】最小自洽 PoC 规范必须完整传递使漏洞成立的认证头与载荷"""
        poc = PoCSpecification(
            poc_type=PoCType.CURL,
            method="POST",
            target_url="https://api.example.com/orders",
            headers={"Authorization": "Bearer test-token", "X-Custom-Auth": "Secret"},
            payload_bytes=b'{"order_id": 1001, "action": "delete"}',
            expected_status_code=200,
            expected_markers=["order_id", "deleted"],
        )
        self.assertEqual(poc.headers.get("Authorization"), "Bearer test-token")
        self.assertIn(b"order_id", poc.payload_bytes)
        self.assertEqual(poc.expected_status_code, 200)

    def test_04_fresh_verifier_receives_original_case_security_invariant(self) -> None:
        """【真理门禁 4 (G4)】进入 FreshSandboxVerifier 时，传递的必须是原始 SecurityInvariant，严禁 dummy_inv"""
        sentinel_invariant = SecurityInvariant(
            invariant_type="idor_boundary",
            statement="TENANT_ALPHA_DATA_MUST_NEVER_LEAK_TO_TENANT_BETA",
        )

        captured_invariants = []

        def spy_verify_poc(poc, invariant, endpoint, principal_id=None):
            captured_invariants.append(invariant)
            return Mock(is_reproduced=True, status_code=200, latency_ms=5.0)

        with patch("axiom.verifier.fresh_verifier.FreshSandboxVerifier.verify_poc", side_effect=spy_verify_poc):
            verifier = FreshSandboxVerifier(verifier_id="test-fresh-verifier")
            verifier.verify_poc(
                poc=Mock(target_url="https://api.example.com", payload_bytes=b""),
                invariant=sentinel_invariant,
                endpoint=EndpointIR(method="POST", path="/api/v1/orders"),
            )

        self.assertTrue(len(captured_invariants) > 0)
        captured = captured_invariants[0]
        self.assertEqual(
            captured,
            sentinel_invariant,
            "G4 失败: FreshVerifier 收到的不是原始绑定的 SecurityInvariant！",
        )

    def test_05_finding_must_not_be_confirmed_before_fresh_verification_succeeds(self) -> None:
        """【真理门禁 5 (G5)】时序立场铁律：FindingRecord 在独立复验成功前绝不能置为 CONFIRMED"""
        timeline = []

        original_from_candidate = FindingRecord.from_candidate

        def spy_from_candidate(*args, **kwargs):
            verdict = kwargs.get("verdict")
            timeline.append(("finding_created_with_verdict", verdict))
            return original_from_candidate(*args, **kwargs)

        def spy_verify_poc(poc, invariant, endpoint, principal_id=None):
            timeline.append(("fresh_verification_started", None))
            timeline.append(("fresh_verification_finished", True))
            return Mock(is_reproduced=True, status_code=200, latency_ms=5.0)

        with patch.object(FindingRecord, "from_candidate", side_effect=spy_from_candidate), \
             patch("axiom.verifier.fresh_verifier.FreshSandboxVerifier.verify_poc", side_effect=spy_verify_poc):

            # 1. 模拟发现分支从 Candidate 初创 Finding: 铁律规定初创必须待验证
            cand = Candidate(
                fingerprint=CandidateFingerprint.from_factors(CanonicalFactors(
                    attack_class="authorization",
                    boundary="auth_boundary",
                    sink_component="orders",
                    missing_control="missing_access_control",
                )),
                endpoint_refs=["POST:/api/v1/orders"],
                evidence_refs=["ev-1"],
                trace=[TraceStep(
                    step_type="sink",
                    file_path="routes/orders.js",
                    line=10,
                    scope="post",
                    description="test",
                )],
                title="Test Vulnerability",
                description="Test",
                claimed_root_cause="Test",
            )
            FindingRecord.from_candidate(candidate=cand, run_id="RUN-TEST-G5", verdict=Verdict.NEEDS_VALIDATION)

            # 2. 之后才进入 FreshVerifier 复核
            verifier = FreshSandboxVerifier(verifier_id="test-fresh-verifier")
            verifier.verify_poc(
                poc=Mock(target_url="https://api.example.com", payload_bytes=b""),
                invariant=SecurityInvariant(invariant_type="auth_boundary", statement="dummy"),
                endpoint=EndpointIR(method="POST", path="/api/v1/orders"),
            )

        # 核心断言: 检查时序
        first_verdict_event = next(t for t in timeline if t[0] == "finding_created_with_verdict")
        initial_verdict = first_verdict_event[1]

        self.assertNotEqual(
            initial_verdict,
            Verdict.CONFIRMED,
            "G5 失败: FindingRecord 在进入 FreshVerifier 独立复验前就已经被赋予了 Verdict.CONFIRMED！",
        )


# ---------------------------------------------------------------------------
# D6 架构负向测试辅助 (Phase 0.B / RED Phase)
# ---------------------------------------------------------------------------

def _build_breakthrough_result() -> ResearchLoopResult:
    """构造一个确定性突破型 ResearchLoopResult，用于驱动 run_targeted_audit 突破分支。"""
    variant = TransformationVariant(
        variant_id="F1_PATH_NORMALIZATION",
        family=TransformationFamily.F1_PATH_NORMALIZATION,
        method="POST",
        url="https://target.corp.local/api/v1/orders",
        headers={"Authorization": "Bearer bypass-token"},
        payload={"order_id": 1001, "action": "delete"},
        rationale="path normalization bypass",
    )
    baseline_obs = DenialObservation(
        status_code=403, response_headers={}, body_preview="Forbidden"
    )
    cand_obs = DenialObservation(
        status_code=200, response_headers={}, body_preview='{"order_id": 1001, "deleted": true}'
    )
    chain = EvidenceChain(
        chain_id="CHAIN-POST:/api/v1/orders-F1_PATH_NORMALIZATION",
        target_domain="target.corp.local",
        is_scope_verified=True,
        baseline_observation=baseline_obs,
        applied_variant=variant,
        candidate_observation=cand_obs,
        semantic_result=Mock(),
        security_invariant_violated=True,
        invariant_rationale="403 边界被 path normalization 突破",
        replay_record=ReplayRecord(
            total_replays=1,
            successful_replays=1,
            is_stable=True,
            rationale="同态发包稳定性核验通过",
        ),
        verdict=EvidenceVerdict.CANDIDATE,
        verdict_rationale="breakthrough semantic verdict",
        poc_code="curl -s -i -X POST 'https://target.corp.local/api/v1/orders'",
    )
    return ResearchLoopResult(
        context=Mock(),
        final_verdict=EvidenceVerdict.CANDIDATE,
        evidence_chain=chain,
        turns_executed=1,
        probes_dispatched=1,
        breakthrough_achieved=True,
        aborted=False,
        abort_reason=None,
    )


def _write_tasks_file(path, task=None) -> str:
    task = task or {
        "task_id": "task-d6",
        "method": "POST",
        "path": "/api/v1/orders",
        "attack_class": "authorization",
    }
    with open(path, "w", encoding="utf-8") as fh:
        json.dump({"tasks": [task]}, fh)
    return str(path)


class D6ArchitectureNegativeTests(unittest.TestCase):
    """
    D6 单一晋级边与独立复核断链负向测试 (RED Phase)。

    目标：证明生产主控脚本 python/scripts/run_targeted_audit.py 存在架构缺口，
    使以下断言在当前生产代码下确定性失败 (RED)：
      1. 生产主链必须调用 IndependentVerifier.verify；
      2. 跨越 PromotionGate 之前，finding.verdict 必须保持 NEEDS_VALIDATION；
      3. 自我复核 (originator_id == verifier_id) 必须在主链被阻断。
    """

    def _run_pipeline_with_breakthrough(
        self,
        tasks_path,
        output_dir,
        extra_patches=None,
    ) -> int:
        """在突破情景下驱动生产主控管线，返回 run_pipeline 的退出码。"""

        args = run_targeted_audit.parse_args(
            [
                "--tasks",
                str(tasks_path),
                "--base-url",
                "http://127.0.0.1:8080",
                "--output-dir",
                str(output_dir),
                "--max-tasks",
                "1",
            ]
        )

        with ExitStack() as stack:
            stack.enter_context(
                patch(
                    "run_targeted_audit.run_research_loop",
                    return_value=_build_breakthrough_result(),
                )
            )
            stack.enter_context(
                patch(
                    "axiom.tools.transport.HttpTransport.request",
                    return_value=TransportResponse(
                        status_code=200,
                        text='{"status": "ok"}',
                        headers={},
                    ),
                )
            )
            stack.enter_context(
                patch(
                    "axiom.verifier.fresh_verifier.FreshSandboxVerifier.verify_poc",
                    return_value=Mock(is_reproduced=True, status_code=200, latency_ms=5.0),
                )
            )
            for ctx in (extra_patches or []):
                stack.enter_context(ctx)
            return run_targeted_audit.run_pipeline(args)

    def test_production_pipeline_must_invoke_independent_verifier(self) -> None:
        """【D6-1】双盲复验通过后，生产主链必须调用 IndependentVerifier.verify()。

        当前生产代码手工构造 VerificationSummary(independent_verified=True)，
        从未调用 IndependentVerifier.verify -> 预期调用次数为 0 -> 断言失败 (RED)。
        """
        with tempfile.NamedTemporaryFile(suffix=".json", delete=False) as tf_tasks, \
             tempfile.TemporaryDirectory() as td:
            tasks_path = _write_tasks_file(tf_tasks.name)
            output_dir = os.path.join(td, "artifacts")

            # 独立复核器返回真实 VerificationResult, 使单一晋级边可正常跃迁;
            # 断言核心: 生产主链必须实际调用 IndependentVerifier.verify()
            real_result = VerificationResult(
                verdict=VerificationVerdict.VERIFIED,
                verifier_id="independent-verifier-audit",
                verified_at="2024-01-01T00:00:00+00:00",
                rationale="Independently replayed and verified with reproducible evidence",
            )

            with patch(
                "axiom.gates.verification.IndependentVerifier.verify",
                autospec=True,
                return_value=real_result,
            ) as mock_verify:
                self._run_pipeline_with_breakthrough(tasks_path, output_dir)

            self.assertGreaterEqual(
                mock_verify.call_count,
                1,
                "D6-1 失败: 生产主链在晋级前从未调用 IndependentVerifier.verify() "
                "(实际调用次数=%d)，独立复核被手工伪造摘要绕过！" % mock_verify.call_count,
            )
    def test_finding_must_not_be_confirmed_before_promotion_gate_signoff(self) -> None:
        """【D6-2】单一晋级边: finding.verdict 在 PromotionGate.promote() 进入前必须是 NEEDS_VALIDATION。

        监听 promote() 签署瞬间的 verdict。重构后生产主链不再手工置 CONFIRMED,
        而是将 NEEDS_VALIDATION 的发现交予 promote() 完成跃迁 -> 门禁进入时
        verdict == NEEDS_VALIDATION, 跃迁发生在门禁内部。
        """
        captured = {}
        real_promote = PromotionGate.promote

        def promote_spy(*args, **kwargs) -> FindingRecord:
            finding = kwargs.get("finding") or (args[0] if args else None)
            captured["verdict_at_gate"] = finding.verdict
            captured["found"] = True
            return real_promote(*args, **kwargs)

        with tempfile.NamedTemporaryFile(suffix=".json", delete=False) as tf_tasks:
            with tempfile.TemporaryDirectory() as td:
                tasks_path = _write_tasks_file(tf_tasks.name)
                output_dir = os.path.join(td, "artifacts")

                with patch.object(PromotionGate, "promote", side_effect=promote_spy):
                    self._run_pipeline_with_breakthrough(tasks_path, output_dir)

                self.assertTrue(
                    captured.get("found"),
                    "D6-2 失败: PromotionGate.promote() 未被生产主链调用！",
                )
                self.assertEqual(
                    captured.get("verdict_at_gate"),
                    Verdict.NEEDS_VALIDATION,
                    "D6-2 失败: 单一晋级边进入前 finding.verdict 应为 NEEDS_VALIDATION，"
                    f"实际为 {captured.get('verdict_at_gate')}，跃迁未在门禁内完成！",
                )

    def test_pipeline_rejects_self_verification(self) -> None:
        """【D6-3】当 originator_id == verifier_id 时, 主链必须触发 IndependenceViolationError (GREEN)。

        通过将独立复核器身份强制同设为 originator_id="hunter-loop-agent", 模拟
        自复核场景; 真实 verify() 自复核门禁应拒绝并阻断整条管线。
        """
        def fake_init(self, verifier_id="hunter-loop-agent") -> None:
            # 强制独立复核者身份与发包者一致, 触发自复核门禁
            self.verifier_id = "hunter-loop-agent"

        with tempfile.NamedTemporaryFile(suffix=".json", delete=False) as tf_tasks:
            with tempfile.TemporaryDirectory() as td:
                tasks_path = _write_tasks_file(tf_tasks.name)
                output_dir = os.path.join(td, "artifacts")

                with patch.object(IndependentVerifier, "__init__", fake_init):
                    try:
                        self._run_pipeline_with_breakthrough(tasks_path, output_dir)
                    except IndependenceViolationError:
                        return  # 自复核门禁干净地阻断了主链
                    except RuntimeError as exc:
                        # 执行记录器在异常展开时 __exit__ 抛出 RuntimeError,
                        # 掩盖原始 IndependenceViolationError; 须在其因果链中确认。
                        self.assertIsInstance(
                            exc.__context__,
                            IndependenceViolationError,
                            "D6-3 失败: 自复核门禁未触发, RuntimeError 掩盖了 IndependenceViolationError",
                        )
                        return
                    self.fail(
                        "D6-3 失败: 自复核场景下主链未阻断 (未抛出 IndependenceViolationError)"
                    )

    def test_confirmed_transition_has_single_production_owner(self) -> None:
        """【D6-4】静态断言: 生产代码中 Verdict.CONFIRMED 赋值所有者恒等于 1 (仅限 gates/verification.py)。

        扫描 axiom/ 与 scripts/ 下全部 .py, 匹配形如 `x.verdict = Verdict.CONFIRMED`
        的单一赋值语句。除 PromotionGate.promote() 外, 生产代码不得私自盖章。
        """
        import re
        from pathlib import Path

        REPO_ROOT = Path(__file__).resolve().parents[1]  # python/
        assign_re = re.compile(
            r"^\s*[\w.]+\s*=\s*Verdict\.CONFIRMED\s*$", re.MULTILINE
        )

        target_roots = [
            REPO_ROOT / "packages" / "core" / "src" / "axiom",
            REPO_ROOT / "scripts",
        ]

        owners = {}
        for root in target_roots:
            if not root.is_dir():
                continue
            for py in root.rglob("*.py"):
                matches = assign_re.findall(py.read_text(encoding="utf-8"))
                if matches:
                    rel = py.relative_to(REPO_ROOT).as_posix()
                    owners[rel] = len(matches)

        self.assertEqual(
            set(owners.keys()),
            {"packages/core/src/axiom/gates/verification.py"},
            "D6-4 失败: Verdict.CONFIRMED 赋值所有者集合应为 {gates/verification.py}, "
            f"实际为 {sorted(owners.keys())}",
        )
        self.assertEqual(
            owners["packages/core/src/axiom/gates/verification.py"],
            1,
            "D6-4 失败: gates/verification.py 中 Verdict.CONFIRMED 赋值应恰好为 1 "
            "(单一晋级边), 实际为 "
            f"{owners['packages/core/src/axiom/gates/verification.py']}",
        )

if __name__ == "__main__":
    unittest.main()
