# -*- coding: utf-8 -*-
"""
Axiom Atomic Task 14: Bounty Submission Package — Trace Fidelity Contract

目标: 修复 BountySubmissionPackage 在 compose_from_finding() -> render_markdown()
      审计链中 trace 信息静默丢失的问题。

审计链:
    FindingRecord.trace
        |
        v
    BountySubmissionPackage.compose_from_finding()   (允许改: reporting/models.py)
        |
        v
    render_markdown()

约束:
    * 不修改: reporting/projector.py / gates/bounty_eligibility.py
              scripts/run_targeted_audit.py
    * 只允许新增本测试文件
    * 无网络 / 无 DNS / socket / curl / subprocess

判定:
    GREEN => 生产代码已满足 trace 保真契约。
    RED   => 契约被违反 (AT13 已确认为 RED: 模型无 trace 字段, 投影丢弃 trace)。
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
# Fixtures / Helpers
# ---------------------------------------------------------------------------
_ENDPOINT = EndpointIR(method="GET", path="/api/v1/users/42",
                       endpoint_id="GET:/api/v1/users/42")
_SCOPE = "target.example.com"

_TRACE_A = [
    TraceStep(
        step_type="HTTP_REQUEST",
        file_path="recon.py",
        line=120,
        scope="target.example.com",
        description="GET /api/users",
    )
]

_TRACE_B = [
    TraceStep(
        step_type="DATA_ACCESS",
        file_path="orders_service.py",
        line=77,
        scope="loadUser",
        description="Selects user row without tenant scoping",
    )
]


def _make_finding(
    evidence_refs: List[str],
    poc_code: Optional[str],
    trace: Optional[List[TraceStep]],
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
        title="BOLA Cross-Tenant Data Leakage in Users Service",
        description="Tenant isolation broken at user entity resolution",
        claimed_root_cause="Missing owner verification on user entity",
        endpoint_refs=["GET:/api/v1/users/42"],
        trace=list(trace) if trace is not None else [],
        evidence_refs=list(evidence_refs),
    )
    return FindingRecord.from_candidate(
        candidate=cand,
        run_id="RUN-AT14",
        verdict=Verdict.CONFIRMED,
        severity=Severity.HIGH,
        root_cause="Missing owner check on user entity resolution",
        execution=ExecutionRecord(
            status_code=200,
            method="GET",
            url="https://target.example.com/api/v1/users/42",
            response_summary='{"user_id": 42, "tenant": "tenant-alpha"}',
        ),
        remediation=Remediation(
            summary="Enforce tenant boundary checks",
            guidance="Verify session.tenant_id matches user.tenant_id",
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
# A. package.trace 存在且字段一致
# ---------------------------------------------------------------------------
def test_a_package_trace_exists_and_preserves_fields() -> None:
    """【契约 A】finding.trace 经 compose_from_finding 后必须映射为 package.trace，
    且每个 TraceStep 字段保持逐字段一致。"""
    pkg = _compose(_make_finding(["evidence-users-42"], "curl ...", _TRACE_A))
    assert hasattr(pkg, "trace"), "BountySubmissionPackage 缺少 trace 字段"
    assert isinstance(pkg.trace, list)
    assert len(pkg.trace) == len(_TRACE_A)
    for src, dst in zip(_TRACE_A, pkg.trace):
        assert dst.step_type == src.step_type
        assert dst.file_path == src.file_path
        assert dst.line == src.line
        assert dst.scope == src.scope
        assert dst.description == src.description


# ---------------------------------------------------------------------------
# B. render_markdown() 包含 ## Program Trace 与内容
# ---------------------------------------------------------------------------
def test_b_markdown_contains_program_trace_section() -> None:
    """【契约 B】render_markdown() 必须包含 '## Program Trace' 段，
    且包含格式化后的 trace 条目。"""
    md = _compose(_make_finding(["evidence-users-42"], "curl ...", _TRACE_A)).render_markdown()
    assert "## Program Trace" in md
    # 格式化规范: [TYPE] file:line (scope) — description
    assert "[HTTP_REQUEST]" in md
    assert "recon.py:120" in md
    assert "target.example.com" in md
    assert "GET /api/users" in md


def test_b_trace_format_line_shape() -> None:
    """【契约 B-副】trace 渲染必须遵循 [TYPE] file:line (scope) — description 单行形状"""
    md = _compose(_make_finding(["evidence-users-42"], "curl ...", _TRACE_A)).render_markdown()
    expected_line = "[HTTP_REQUEST] recon.py:120 (target.example.com) — GET /api/users"
    assert expected_line in md


# ---------------------------------------------------------------------------
# C. trace 修改敏感性 (markdown_A != markdown_B)
# ---------------------------------------------------------------------------
def test_c_trace_change_is_caught() -> None:
    """【契约 C】不同 trace 输入必须产生不同的 markdown 输出 => 非 vacuous pass"""
    md_a = _compose(_make_finding(["evidence-users-42"], "curl ...", _TRACE_A)).render_markdown()
    md_b = _compose(_make_finding(["evidence-users-42"], "curl ...", _TRACE_B)).render_markdown()
    assert md_a != md_b
    # 敏感性确认: 双方各自的 trace 内容必须各就各位
    assert "recon.py:120" in md_a and "recon.py:120" not in md_b
    assert "orders_service.py:77" in md_b and "orders_service.py:77" not in md_a


# ---------------------------------------------------------------------------
# D. 空 trace: 明确语义 (显式空标记 或 ValueError)，禁止静默丢失
# ---------------------------------------------------------------------------
def test_d_empty_trace_explicit_semantics() -> None:
    """【契约 D】空 trace 必须明确失败 (ValueError) 或明确为空语义
    (summary/section 含显式空标记)。禁止静默丢弃、不产生任何 trace 痕迹。"""
    pkg = _compose(_make_finding(["evidence-users-42"], "curl ...", []))
    md = pkg.render_markdown()
    # 可接受语义之一: 显式空标记
    explicit_empty = any(
        marker in md.lower()
        for marker in ("program trace: (none)", "(none)", "no trace", "无追踪")
    )
    assert explicit_empty, (
        f"empty trace produced no trace section/marker: {md!r}; "
        "expected explicit empty semantics or ValueError"
    )


def test_d_no_silent_loss_when_trace_present() -> None:
    """【契约 D-副】有 trace 时不得出现显式空标记 (避免 'has trace' 被误报为 none)"""
    md = _compose(_make_finding(["evidence-users-42"], "curl ...", _TRACE_A)).render_markdown()
    assert "(none)" not in md.lower()


# ---------------------------------------------------------------------------
# 防御性: 入口符号稳定
# ---------------------------------------------------------------------------
def test_chain_entrypoint_stable() -> None:
    """防御性: compose_from_finding 与 render_markdown 存在且可调用"""
    assert callable(BountySubmissionPackage.compose_from_finding)
    md = _compose(_make_finding(["evidence-users-42"], "curl ...", _TRACE_A)).render_markdown()
    assert md.startswith("# Bug Bounty Vulnerability Submission:")
