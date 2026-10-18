# -*- coding: utf-8 -*-
"""
Axiom 证据身份绑定与跨运行隔离验收（Task 05）契约测试。

核心问题：一个候选或一次运行产生的验证结果 / Receipt / 证据，能否被错误地复用于
另一个候选或另一运行，并继续通过下游验证、晋升或提交准备？

测试策略：尽量通过真实生产入口走到 Receipt 创建与消费边界，而非只测试独立 helper。
- 生产入口 A：`run_targeted_audit.build_submission_handoff_results`（11-K -> 11-L -> 11-M ->
  11-N -> Review Handoff 真实 RuntimeBoundary 委托链）。
- 生产入口 B：各 Boundary 的 `confirm / create_receipt / prepare_submission / prepare_package`
  （Fail-Closed 契约边界）。

每条结论标注 [事实]/[推论]/[UNKNOWN]。不访问公网、不向真实目标发包、不创建/修改 REAL 授权。
"""

import os
import sys
import unittest

_CORE_SRC = os.path.join(
    os.path.dirname(os.path.abspath(__file__)), "..", "..", "packages", "core", "src",
)
if _CORE_SRC not in sys.path:
    sys.path.insert(0, _CORE_SRC)

_SCRIPTS_DIR = os.path.join(
    os.path.dirname(os.path.abspath(__file__)), "..", "scripts",
)
if _SCRIPTS_DIR not in sys.path:
    sys.path.insert(0, _SCRIPTS_DIR)

import run_targeted_audit  # noqa: E402
from axiom.brain.canary_fresh_confirmation_integration import (  # noqa: E402
    FreshEvidenceConfirmationBoundary,
    FRESH_CONFIRMATION_READY,
    FRESH_CONFIRMATION_BLOCKED,
)
from axiom.brain.canary_runtime_evidence_integration import (  # noqa: E402
    CanaryRuntimeEvidence,
    RUNTIME_EVIDENCE_READY,
)
from axiom.findings.models import FindingRecord, Verdict  # noqa: E402
from axiom.oracle.invariant import InvariantEvaluation  # noqa: E402
from axiom.verifier.fresh_verifier import FreshVerificationResult  # noqa: E402


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------
def _fresh_result(verifier_id: str = "fresh-A", content_hash: str = "sha256:aaa",
                  is_reproduced: bool = True, invariant_status: str = "vulnerable"):
    """构造一条 FreshVerificationResult。verifier_id / content_hash 用于区分来源候选。"""
    return FreshVerificationResult(
        is_reproduced=is_reproduced,
        status_code=200,
        raw_bytes=b'{"status":"ok"}',
        content_hash=content_hash,
        invariant_evaluation=InvariantEvaluation(
            invariant_type="auth_boundary",
            status=invariant_status,
            rationale="independent reproduction",
        ),
        latency_ms=12.3,
        verifier_id=verifier_id,
        reproduced_curl="curl -s -i -X GET 'http://127.0.0.1:1/ok'",
        sandbox_id="sandbox-xyz",
        principal_id="principal-xyz",
        session_fingerprint="session-fp-xyz",
        credential_epoch=1,
        error_message=None,
    )


def _finding(fingerprint: str, evidence_ref: str, endpoint_ref: str,
             verdict: Verdict = Verdict.CONFIRMED):
    """构造一条 FindingRecord。"""
    return FindingRecord(
        finding_id=f"FINDING-{fingerprint}",
        verdict=verdict,
        fingerprint=fingerprint,
        title=f"Access Control Bypass on {endpoint_ref}",
        description="Independent fresh verification reproduced the bypass.",
        endpoint_refs=[endpoint_ref],
        evidence_refs=[evidence_ref],
    )


def _ready_status(handoff_entry):
    return (
        handoff_entry["preparation_result"].preparation_status == "SUBMISSION_PREPARATION_READY"
        and handoff_entry["confirmation"].confirmation_status == FRESH_CONFIRMATION_READY
        and handoff_entry["receipt"].receipt_status == "VERIFICATION_RECEIPT_READY"
    )


# ---------------------------------------------------------------------------
# 生产入口 A：build_submission_handoff_results 身份绑定验收
# ---------------------------------------------------------------------------
class ProductionEntryIdentityBindingTests(unittest.TestCase):
    """通过生产入口 build_submission_handoff_results 走到 Receipt 创建与消费边界。"""

    # ---- 正向控制组：一致身份 → READY ----
    def test_01_positive_control_consistent_identity_ready(self):
        """【事实】同一 Finding 的完整身份（evidence_id/target_identity/scope/fresh 按
        fingerprint 绑定）经全链 → READY。"""
        finding = _finding("fp-A", "EV-A", "GET:/A")
        fresh_results = {finding.fingerprint: _fresh_result(verifier_id="fresh-A")}
        handoff = run_targeted_audit.build_submission_handoff_results(
            findings=[finding],
            target_scope="tenant_isolation",
            fresh_results=fresh_results,
        )
        self.assertIn("fp-A", handoff)
        self.assertTrue(_ready_status(handoff["fp-A"]))
        # 身份由同一 Finding 派生：evidence_id ← evidence_refs[0]，target ← endpoint_refs[0]
        self.assertEqual(handoff["fp-A"]["receipt"].evidence_id, "EV-A")
        self.assertEqual(handoff["fp-A"]["receipt"].target_identity, "GET:/A")

    # ---- 跨候选：候选 A 的验证结果用于候选 B ----
    def test_02_cross_candidate_fresh_result_reused(self):
        """【事实】把候选 A 的真实 FreshVerificationResult 经候选 B 的 fingerprint 键传入，
        B 仍经全链产出 READY（消费端只校验 fresh 的 is_reproduced/invariant，不校验
        fresh_result 与候选 B 的证据身份对应）。"""
        finding_a = _finding("fp-A", "EV-A", "GET:/A")
        finding_b = _finding("fp-B", "EV-B", "GET:/B")
        fresh_a = _fresh_result(verifier_id="fresh-A", content_hash="sha256:aaa")
        # B 的 fingerprint 键下放入 A 的验证结果（跨候选复用）
        fresh_results = {
            finding_a.fingerprint: fresh_a,
            finding_b.fingerprint: fresh_a,  # ← 复用 A 的结果
        }
        handoff = run_targeted_audit.build_submission_handoff_results(
            findings=[finding_a, finding_b],
            target_scope="tenant_isolation",
            fresh_results=fresh_results,
        )
        self.assertIn("fp-B", handoff)
        self.assertTrue(_ready_status(handoff["fp-B"]), "跨候选复用应仍产出 READY")
        # 关键：B 的 receipt 携带的是 B 自己的证据身份（EV-B / GET:/B），
        # 但确认它通过的是 A 的验证结果（verifier_id=fresh-A）。
        self.assertEqual(handoff["fp-B"]["receipt"].evidence_id, "EV-B")
        self.assertEqual(handoff["fp-B"]["confirmation"].evidence_id, "EV-B")
        self.assertEqual(
            handoff["fp-B"]["confirmation"].reason,
            "fresh independent double-blind reproduction corroborates canary evidence",
        )

    # ---- 跨运行：run/attempt A 的验证结果用于 run/attempt B ----
    def test_03_cross_run_fresh_result_reused(self):
        """【事实】FreshVerificationResult 不含 run_id / attempt 字段；把 run-A 的验证结果
        传入另一条（模拟 run-B）finding 的 fingerprint 键，仍产出 READY。"""
        finding_run_a = _finding("fp-X", "EV-X", "GET:/X")
        finding_run_b = _finding("fp-Y", "EV-Y", "GET:/Y")
        fresh_from_run_a = _fresh_result(verifier_id="fresh-runA", content_hash="sha256:runA")
        # run-B 的 finding 复用 run-A 的验证结果（无 run_id 隔离）
        fresh_results = {
            finding_run_a.fingerprint: fresh_from_run_a,
            finding_run_b.fingerprint: fresh_from_run_a,  # ← 跨运行复用
        }
        handoff = run_targeted_audit.build_submission_handoff_results(
            findings=[finding_run_a, finding_run_b],
            target_scope="tenant_isolation",
            fresh_results=fresh_results,
        )
        self.assertIn("fp-Y", handoff)
        self.assertTrue(_ready_status(handoff["fp-Y"]), "跨运行复用应仍产出 READY")

    # ---- evidence 引用不一致组合 ----
    def test_04_evidence_reference_inconsistency_not_revalidated(self):
        """【事实】evidence_id 与 target_identity 来自 Finding 的不同引用
        （evidence_refs[0] vs endpoint_refs[0]），消费端不做引用完整性交叉校验，
        不一致组合仍产出 READY。"""
        finding = _finding("fp-M", "EV-MISMATCH", "GET:/MISMATCH")
        fresh_results = {finding.fingerprint: _fresh_result()}
        handoff = run_targeted_audit.build_submission_handoff_results(
            findings=[finding],
            target_scope="some_scope",
            fresh_results=fresh_results,
        )
        self.assertTrue(_ready_status(handoff["fp-M"]))
        # evidence_id / target_identity / scope 各自独立透传，无交叉校验失败
        self.assertEqual(handoff["fp-M"]["receipt"].evidence_id, "EV-MISMATCH")
        self.assertEqual(handoff["fp-M"]["receipt"].target_identity, "GET:/MISMATCH")
        self.assertEqual(handoff["fp-M"]["receipt"].scope, "some_scope")

    # ---- 未确认候选不会被误提交（下游过滤）----
    def test_05_needs_validation_finding_not_packaged_as_confirmed(self):
        """【事实】build_submission_handoff_results 仅对 Verdict.CONFIRMED 的 Finding
        生成草稿；NEEDS_VALIDATION 候选被跳过（不进入交接）。"""
        needs_val = _finding("fp-NV", "EV-NV", "GET:/NV", verdict=Verdict.NEEDS_VALIDATION)
        confirmed = _finding("fp-C", "EV-C", "GET:/C")
        fresh_results = {
            needs_val.fingerprint: _fresh_result(verifier_id="fresh-NV"),
            confirmed.fingerprint: _fresh_result(verifier_id="fresh-C"),
        }
        handoff = run_targeted_audit.build_submission_handoff_results(
            findings=[needs_val, confirmed],
            target_scope="tenant_isolation",
            fresh_results=fresh_results,
        )
        self.assertNotIn("fp-NV", handoff, "NEEDS_VALIDATION 不应进入交接")
        self.assertIn("fp-C", handoff)


# ---------------------------------------------------------------------------
# 生产入口 B：Boundary 消费端是否重新校验身份（非只信任创建端）
# ---------------------------------------------------------------------------
class BoundaryRevalidationTests(unittest.TestCase):
    """直接在各 Boundary 消费端制造不一致组合，验证是否重新校验而非只信任状态串。"""

    def test_06_confirm_does_not_crosscheck_fresh_vs_evidence_identity(self):
        """【事实】FreshEvidenceConfirmationBoundary.confirm 的身份来自 CanaryRuntimeEvidence
        （evidence_id/target_identity/scope），fresh_result 只校验 is_reproduced/invariant，
        不校验 fresh_result 与 evidence 的对应。传入 evidence_A + fresh_B（均合法）→ READY。"""
        boundary = FreshEvidenceConfirmationBoundary()
        evidence_a = CanaryRuntimeEvidence(
            receipt_id="EV-A", runtime_reference="EV-A",
            target_identity="GET:/A", scope="scope-a",
            evidence_status=RUNTIME_EVIDENCE_READY,
        )
        fresh_b = _fresh_result(verifier_id="fresh-B", content_hash="sha256:bbb")
        result = boundary.confirm(evidence_a, fresh_b)
        self.assertEqual(result.confirmation_status, FRESH_CONFIRMATION_READY)
        # 身份来自 evidence，fresh 的“来源”不参与判定
        self.assertEqual(result.evidence_id, "EV-A")

    def test_07_missing_fresh_for_candidate_blocks(self):
        """【事实】候选的 fresh 结果缺失 → FreshEvidenceConfirmation BLOCK → 该候选不晋级。
        （正向负向对照：缺失被正确拒绝。）"""
        finding = _finding("fp-Z", "EV-Z", "GET:/Z")
        handoff = run_targeted_audit.build_submission_handoff_results(
            findings=[finding],
            target_scope="tenant_isolation",
            fresh_results={},  # fresh 缺失
        )
        self.assertNotIn("fp-Z", handoff)

    def test_08_not_reproduced_fresh_blocks(self):
        """【事实】fresh 未复现 → BLOCK → 该候选不晋级。"""
        finding = _finding("fp-R", "EV-R", "GET:/R")
        fresh_results = {finding.fingerprint: _fresh_result(is_reproduced=False)}
        handoff = run_targeted_audit.build_submission_handoff_results(
            findings=[finding],
            target_scope="tenant_isolation",
            fresh_results=fresh_results,
        )
        self.assertNotIn("fp-R", handoff)


if __name__ == "__main__":
    unittest.main()
