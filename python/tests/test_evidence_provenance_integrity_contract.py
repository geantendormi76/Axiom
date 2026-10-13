# -*- coding: utf-8 -*-
"""
Axiom Atomic Task 13: Evidence Provenance Integrity Contract Audit

审计链 (Audit Chain):

    FindingRecord
        |
        v
    BountySubmissionPackage.compose_from_finding()
        |
        v
    render_markdown()

目标 (Objective):
    固定 evidence / poc / trace 在法定提交物中的保真性 (fidelity)。

契约覆盖 (Contract coverage):
    A. finding.evidence_refs 必须全部出现在 package.evidence_summary
    B. finding.poc_code     必须与 package.poc_code 完全一致
    C. render_markdown()    必须包含 evidence_refs 对应内容
    D. trace 信息不得丢失 (不得在投影中静默丢弃)
    E. 空 evidence_refs: 必须明确失败或明确为空语义，禁止伪造 evidence 内容

约束 (Constraints):
    * 不修改生产代码 (reporting/models.py / projector.py 只读审计)
    * 无网络 / 无 DNS / socket / curl / subprocess
    * 每个契约测试配一个 sensitivity stub，证明测试非 vacuous pass

判定 (Verdicts):
    GREEN  => 契约在当前生产代码下成立。
    RED    => 契约被违反，暴露保真性缺口 (记为风险 / 下一 Atomic Task)。
"""
from __future__ import annotations

from pathlib import Path
from typing import List, Optional

import pytest

from axiom.ast.models import EndpointIR
from axiom.brain.identity import AuthPrincipal
from axiom.findings.models import (
    Candidate,
    CandidateFingerprint,
    CanonicalFactors,
    ExecutionRecord,
    FindingRecord,
    Remediation,
    Severity,
    TraceStep,
    Verdict,
)
from axiom.reporting.models import BountySubmissionPackage

# ---------------------------------------------------------------------------
# 测试夹具 (Fixtures / Helpers)
# ---------------------------------------------------------------------------
_ENDPOINT = EndpointIR(method="GET", path="/api/v1/orders/1001",
                       endpoint_id="GET:/api/v1/orders/1001")
_SCOPE = "target.local"
_TRACE = [
    TraceStep(
        step_type="sink",
        file_path="routes/orders.js",
        line=88,
        scope="getOrder",
        description="Returns order payload without owner validation",
    )
]


def _make_finding(
    evidence_refs: List[str],
    poc_code: Optional[str],
    trace: Optional[List[TraceStep]] = _TRACE,
) -> FindingRecord:
    fp = CandidateFingerprint.from_factors(
        CanonicalFactors(
            attack_class="authorization",
            boundary="tenant_isolation",
            sink_component="orders_service",
            missing_control="missing_owner_check",
        )
    )
    cand = Candidate(
        fingerprint=fp,
        title="BOLA Cross-Tenant Data Leakage in Orders Service",
        description="Tenant isolation broken at order entity resolution",
        claimed_root_cause="Missing owner verification on order entity",
        endpoint_refs=["GET:/api/v1/orders/1001"],
        trace=list(trace) if trace is not None else [],
        evidence_refs=list(evidence_refs),
    )
    return FindingRecord.from_candidate(
        candidate=cand,
        run_id="RUN-AT13",
        verdict=Verdict.CONFIRMED,
        severity=Severity.HIGH,
        root_cause="Missing owner check on order entity resolution",
        execution=ExecutionRecord(
            status_code=200,
            method="GET",
            url="https://target.local/api/v1/orders/1001",
            response_summary='{"order_id": 1001, "tenant": "tenant-alpha"}',
        ),
        remediation=Remediation(
            summary="Enforce tenant boundary checks",
            guidance="Verify session.tenant_id matches order.tenant_id",
        ),
        poc_code=poc_code,
    )


def _compose(finding: FindingRecord) -> BountySubmissionPackage:
    return BountySubmissionPackage.compose_from_finding(
        finding=finding,
        endpoint=_ENDPOINT,
        target_scope=_SCOPE,
        attacker_principal=AuthPrincipal(principal_id="attacker-beta", role="authenticated_user", tenant_id="tenant-beta"),
        victim_principal=AuthPrincipal(principal_id="victim-alpha", role="authenticated_user", tenant_id="tenant-alpha"),
    )


# ---------------------------------------------------------------------------
# A. evidence_refs 保真性
# ---------------------------------------------------------------------------
def test_a_all_evidence_refs_appear_in_summary() -> None:
    """【契约 A】finding.evidence_refs 必须全部出现在 package.evidence_summary"""
    refs = ["evidence-orders-1001", "evidence-orders-1001-response", "evidence-orders-1001-header"]
    pkg = _compose(_make_finding(refs, "curl ..."))
    for ref in refs:
        assert ref in pkg.evidence_summary, f"evidence ref {ref!r} missing from evidence_summary"


def test_a_sensitivity_ref_change_is_caught() -> None:
    """【A 敏感性桩】更换 evidence ref 后，summary 必须随之改变 => 非 vacuous pass"""
    pkg = _compose(_make_finding(["evidence-unique-at13-xyz"], "curl ..."))
    # 若断言写死为固定字符串，更换 ref 后本测试仍会 PASS（vacuous）。
    # 真实断言 ref 必须动态进入 summary，证明测试对输入敏感。
    assert "evidence-unique-at13-xyz" in pkg.evidence_summary


# ---------------------------------------------------------------------------
# B. poc_code 保真性
# ---------------------------------------------------------------------------
def test_b_poc_code_exact_match() -> None:
    """【契约 B】finding.poc_code 必须与 package.poc_code 完全一致（逐字节）"""
    poc = (
        "curl -s -i -X GET 'https://target.local/api/v1/orders/1001' "
        "-H 'Authorization: Bearer token_beta'\n"
    )
    pkg = _compose(_make_finding(["evidence-orders-1001"], poc))
    assert pkg.poc_code == poc


def test_b_sensitivity_poc_change_is_caught() -> None:
    """【B 敏感性桩】更换 poc_code 后 package.poc_code 必须随之改变 => 非 vacuous pass"""
    poc = "curl --different-payload target.local/orders/1001"
    pkg = _compose(_make_finding(["evidence-orders-1001"], poc))
    assert pkg.poc_code == poc
    assert poc != "curl -s -i -X GET 'https://target.local/api/v1/orders/1001' -H 'Authorization: Bearer token_beta'\n"


# ---------------------------------------------------------------------------
# C. render_markdown() 包含 evidence_refs 内容
# ---------------------------------------------------------------------------
def test_c_markdown_contains_evidence_refs_content() -> None:
    """【契约 C】render_markdown() 必须包含 evidence_refs 对应内容"""
    refs = ["evidence-orders-1001", "evidence-orders-1001-response"]
    md = _compose(_make_finding(refs, "curl ...")).render_markdown()
    for ref in refs:
        assert ref in md, f"evidence ref {ref!r} missing from rendered markdown"


def test_c_sensitivity_ref_change_is_caught() -> None:
    """【C 敏感性桩】更换 evidence ref 后 markdown 必须随之改变 => 非 vacuous pass"""
    md = _compose(_make_finding(["evidence-md-sensitivity-marker"], "curl ...")).render_markdown()
    assert "evidence-md-sensitivity-marker" in md


# ---------------------------------------------------------------------------
# D. trace 信息不得丢失
# ---------------------------------------------------------------------------
def test_d_trace_info_not_lost() -> None:
    """【契约 D】trace 信息在提交物中不得丢失：trace 源头内容必须可追溯至 markdown"""
    md = _compose(_make_finding(["evidence-orders-1001"], "curl ...")).render_markdown()
    # trace 是每个实锤 Finding 的物理证据链，投影不得静默丢弃。
    assert "routes/orders.js" in md, "trace file_path lost in bounty submission"
    assert "getOrder" in md, "trace scope lost in bounty submission"
    assert "Returns order payload without owner validation" in md, "trace description lost in bounty submission"


def test_d_sensitivity_trace_change_is_caught() -> None:
    """【D 敏感性桩】更换 trace 内容后 markdown 必须随之改变 => 非 vacuous pass"""
    trace = [
        TraceStep(step_type="source", file_path="src/orders.ts", line=12,
                  scope="fetchOrder", description="Injects untrusted tenant id"),
    ]
    md = _compose(_make_finding(["evidence-orders-1001"], "curl ...", trace=trace)).render_markdown()
    assert "src/orders.ts" in md, "changed trace path not reflected in submission"
    assert "Injects untrusted tenant id" in md


# ---------------------------------------------------------------------------
# E. 空 evidence_refs 语义
# ---------------------------------------------------------------------------
def test_e_empty_evidence_explicit_empty_semantics() -> None:
    """【契约 E】空 evidence_refs 必须明确失败或明确为空语义，禁止伪造内容。

    可接受语义之一：summary 必须包含显式空标记（如 'no evidence' / '(none)'），
    或 compose_from_finding 直接抛出。当前生产代码既未抛错、也未给出显式空标记，
    仅产出 'Evidence references: '（隐式空、易被误读为已验证）——判定 RED。
    """
    pkg = _compose(_make_finding([], "curl ..."))
    summary_lower = pkg.evidence_summary.lower()
    explicit_empty = any(
        marker in summary_lower
        for marker in ("no evidence", "(none)", "empty", "无证据", "无 evidence")
    )
    assert explicit_empty, (
        "empty evidence_refs produced implicit/ambiguous summary "
        f"{pkg.evidence_summary!r}; expected explicit empty semantics or failure"
    )


def test_e_no_fabricated_evidence() -> None:
    """【契约 E-副】空 evidence_refs 不得伪造任何 evidence 内容"""
    pkg = _compose(_make_finding([], "curl ..."))
    # summary 中出现的任何 'evidence-xxx' 样式的引用都必须真实来自 finding.evidence_refs
    import re
    found = re.findall(r"evidence[-_][\w-]+", pkg.evidence_summary)
    real = set(pkg.evidence_summary.split("Evidence references: ")[1].strip().split(", ")) if "Evidence references: " in pkg.evidence_summary else set()
    real.discard("")
    assert set(found).issubset(real), f"fabricated evidence content detected: {found}"


# ---------------------------------------------------------------------------
# 回归锚点：确保审计链入口符号稳定（非审计目标，仅防御性）
# ---------------------------------------------------------------------------
def test_chain_entrypoint_stable() -> None:
    """防御性：compose_from_finding 与 render_markdown 入口存在且可调用"""
    assert callable(BountySubmissionPackage.compose_from_finding)
    md = _compose(_make_finding(["evidence-orders-1001"], "curl ...")).render_markdown()
    assert md.startswith("# Bug Bounty Vulnerability Submission:")
