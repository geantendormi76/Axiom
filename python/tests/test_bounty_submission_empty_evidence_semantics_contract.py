# -*- coding: utf-8 -*-
"""
Axiom Atomic Task 15: Bounty Submission Package — Empty evidence_refs Semantics Contract

目标: 修复 BountySubmissionPackage evidence_summary 对空 evidence_refs 的隐式空语义。

审计链:
    FindingRecord.evidence_refs
        |
        v
    BountySubmissionPackage.compose_from_finding()   (允许改: reporting/models.py)
        |
        v
    package.evidence_summary

约束:
    * 不修改: reporting/projector.py / gates/bounty_eligibility.py
              scripts/run_targeted_audit.py
    * 只允许新增本测试文件
    * 无网络 / 无 DNS / socket / curl / subprocess

判定:
    GREEN => compose_from_finding 对空 evidence_refs 满足明确语义:
            或输出 "Evidence references: (none)"，或抛出 ValueError。
    RED   => 当前实现产出隐式空 "Evidence references: " (AT13 已确认为 RED)。
"""
from __future__ import annotations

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
# Fixtures / Helpers
# ---------------------------------------------------------------------------
_ENDPOINT = EndpointIR(method="GET", path="/api/v1/orders/1001",
                       endpoint_id="GET:/api/v1/orders/1001")
_SCOPE = "target.local"
_TRACE = [
    TraceStep(step_type="sink", file_path="routes/orders.js", line=88,
              scope="getOrder", description="Returns order payload without owner validation"),
]


def _make_finding(evidence_refs: List[str], poc_code: Optional[str]) -> FindingRecord:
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
        description="Tenant isolation broken",
        claimed_root_cause="Missing owner verification",
        endpoint_refs=["GET:/api/v1/orders/1001"],
        trace=list(_TRACE),
        evidence_refs=list(evidence_refs),
    )
    return FindingRecord.from_candidate(
        candidate=cand,
        run_id="RUN-AT15",
        verdict=Verdict.CONFIRMED,
        severity=Severity.HIGH,
        root_cause="Missing owner check on order entity resolution",
        execution=ExecutionRecord(
            status_code=200, method="GET",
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
# 1. 空 evidence_refs: 必须明确语义 (显式 (none) 标记 或 ValueError)
# ---------------------------------------------------------------------------
def test_1_empty_evidence_explicit_semantics() -> None:
    """【契约 1】evidence_refs=[] 时，禁止输出隐式空 "Evidence references: "。
    必须满足之一:
      A. evidence_summary 含显式空标记 "Evidence references: (none)"
      B. compose_from_finding 抛出 ValueError
    """
    pkg = _compose(_make_finding([], "curl ..."))
    summary = pkg.evidence_summary
    # 禁止: 隐式空 (末尾空格、无任何引用内容)
    assert not summary.endswith("Evidence references: "), (
        f"implicit empty evidence_summary rejected: {summary!r}"
    )
    # 可接受语义 A: 显式空标记
    assert "Evidence references: (none)" in summary, (
        f"empty evidence_refs must yield explicit (none) marker: {summary!r}"
    )


def test_1b_no_fabricated_evidence_when_empty() -> None:
    """【契约 1-副】空 evidence_refs 不得伪造任何 evidence 内容"""
    import re
    pkg = _compose(_make_finding([], "curl ..."))
    found = re.findall(r"ev[-_]?[\w:-]+", pkg.evidence_summary)
    # summary 中除显式空标记外不得出现任何 ev:* 样式的引用
    real = [r for r in pkg.evidence_summary.split("Evidence references: ")[1].strip().split(", ") if r]
    assert set(found).issubset(set(real)), f"fabricated evidence when empty: {found}"


# ---------------------------------------------------------------------------
# 2. 非空 evidence_refs: 原样进入 evidence_summary
# ---------------------------------------------------------------------------
def test_2_nonempty_refs_preserved() -> None:
    """【契约 2】非空 evidence_refs 必须逐条原样进入 evidence_summary"""
    refs = ["ev:file:123", "ev:http:456"]
    pkg = _compose(_make_finding(refs, "curl ..."))
    for ref in refs:
        assert ref in pkg.evidence_summary, f"ref {ref!r} missing from evidence_summary"


def test_2b_nonempty_not_marked_none() -> None:
    """【契约 2-副】非空时不得出现 (none) 显式空标记 (避免反向误报)"""
    pkg = _compose(_make_finding(["ev:file:123"], "curl ..."))
    assert "(none)" not in pkg.evidence_summary


# ---------------------------------------------------------------------------
# 3. 敏感性: refs=[] vs refs=["ev:test:1"] -> 输出不同
# ---------------------------------------------------------------------------
def test_3_empty_vs_nonempty_differ() -> None:
    """【契约 3】空与非空必须产生不同输出 => 非 vacuous pass"""
    a = _compose(_make_finding([], "curl ...")).evidence_summary
    b = _compose(_make_finding(["ev:test:1"], "curl ...")).evidence_summary
    assert a != b
    assert "(none)" in a
    assert "ev:test:1" in b


# ---------------------------------------------------------------------------
# 防御性: 入口符号稳定
# ---------------------------------------------------------------------------
def test_chain_entrypoint_stable() -> None:
    """防御性: compose_from_finding 存在且可调用"""
    assert callable(BountySubmissionPackage.compose_from_finding)
