# -*- coding: utf-8 -*-
"""
Axiom Candidate → Fresh PoC 隔离复验最小接线层 (Candidate Fresh PoC Verification Wiring)

职责（Task 34）：
    建立从安全漏洞候选（Candidate）到既有双盲纯净隔离复验引擎
    （FreshSandboxVerifier.verify_poc）的最小、只读、委托式接线。

数据流：

    Candidate + PoCSpecification + SecurityInvariant + EndpointIR + FreshSandboxVerifier
        -> verify_candidate_poc()
        -> FreshSandboxVerifier.verify_poc()   (沿用其 ResearchScope / Authorization / RoE)
        -> CandidateVerificationAttempt         (frozen wrapper，关联血缘与真实裁决)

设计约束（不扩大范围）：
    - 只实现最小接线：不实现网络请求、不复制验证器逻辑，全部发包委托既有
      FreshSandboxVerifier.verify_poc()；其内置 ResearchScope / Authorization / RoE
      门禁由 CurlToolAdapter 自动沿用，不另行绕过或扩大授权。
    - 不修改 fresh_verifier.py / curl_adapter.py / RoE 与 Authorization Gate，
      不改 findings/models.py 既有状态语义，不新建第二套 Verifier / Evidence Kernel。
    - Fail-Closed：状态越界、endpoint 不匹配、证据血缘缺失、PoC 输入缺失时，
      返回 BLOCKED 且不调用验证器，绝不伪造 payload / 目标 URL / 漏洞事实。
    - CandidateVerificationAttempt 只表达验证器实际裁决；不因候选构造成功、PoC
      被构造或请求返回 200 而将候选升级为已确认 Finding（晋级仍由 PromotionGate
      单一边完成）。
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from typing import List, Optional

from axiom.ast.models import EndpointIR
from axiom.brain.hypothesis import SecurityInvariant
from axiom.findings.models import Candidate, CandidateStatus, CandidateFingerprint
from axiom.verifier.fresh_verifier import (
    FreshSandboxVerifier,
    FreshVerificationResult,
    PoCSpecification,
)


# 允许进入验证的候选状态（PROPOSED / VALIDATING）。既有的 SUPPORTED / REJECTED /
# INCONCLUSIVE 视为已脱离验证窗口，Fail-Closed 阻断。
ALLOWED_ENTRY_STATUSES = (CandidateStatus.PROPOSED, CandidateStatus.VALIDATING)

# Fail-Closed 阻断码
_STATUS_NOT_ALLOWED = "STATUS_NOT_ALLOWED"
_MISSING_EVIDENCE = "MISSING_EVIDENCE"
_ENDPOINT_MISMATCH = "ENDPOINT_MISMATCH"
_MISSING_POC_INPUT = "MISSING_POC_INPUT"
_EXECUTOR_MISSING = "EXECUTOR_MISSING"


class CandidateVerificationStatus(str, Enum):
    """一次候选隔离复验的确定性裁决状态（不等同于 Finding 晋级状态）。"""

    REPRODUCED = "reproduced"       # 验证器物理重放确凿击穿
    NOT_REPRODUCED = "not_reproduced"  # 防御生效 / 未复现
    INCONCLUSIVE = "inconclusive"   # 发包失败或证据不足
    BLOCKED = "blocked"             # 前置门禁阻断，未进入真实验证


@dataclass(frozen=True)
class CandidateVerificationError:
    """验证被阻断的确定性原因（Fail-Closed，不伪造结果）。"""

    code: str
    detail: str


@dataclass(frozen=True)
class CandidateVerificationAttempt:
    """
    最小 frozen wrapper：把 Candidate 的血缘（fingerprint / evidence_refs /
    endpoint_refs）与一次隔离复验的真实裁决（FreshVerificationResult）绑定。

    不表达任何未经验证的晋级：is_reproduced 仅反映验证器实际输出，且不触碰
    Candidate.status 与 PromotionGate 晋级通道。
    """

    candidate_fingerprint: CandidateFingerprint
    evidence_refs: List[str]
    endpoint_refs: List[str]
    status: CandidateVerificationStatus
    verification: Optional[FreshVerificationResult] = None
    blocked_error: Optional[CandidateVerificationError] = None

    @property
    def is_reproduced(self) -> bool:
        """仅当验证器物理重放确凿击穿时为 True。"""
        return self.status == CandidateVerificationStatus.REPRODUCED

    @property
    def is_blocked(self) -> bool:
        return self.status == CandidateVerificationStatus.BLOCKED


def verify_candidate_poc(
    candidate: Candidate,
    poc: PoCSpecification,
    invariant: SecurityInvariant,
    endpoint: EndpointIR,
    verifier: FreshSandboxVerifier,
) -> CandidateVerificationAttempt:
    """
    最小 Candidate 验证入口：对候选执行一次隔离双盲 PoC 重放并返回关联裁决。

    Fail-Closed 前置门禁（任一不满足即 BLOCKED，绝不调用验证器、绝不伪造结果）：
      1. Candidate 状态必须允许进入验证（PROPOSED / VALIDATING）；
      2. Candidate 必须携带非空证据血缘（evidence_refs），不得凭空验证；
      3. endpoint.endpoint_id 必须落在 candidate.endpoint_refs 内；
      4. PoCSpecification 必须含显式目标 URL 与 HTTP 方法（不得伪造 payload/URL）。

    全部门禁通过后，委托既有 FreshSandboxVerifier.verify_poc() 执行物理重放，
    并沿用其内置 ResearchScope / Authorization / RoE 约束（不另行绕过或扩大授权）。
    """
    # 0. 执行器门禁（Fail-Closed）：未注入验证器时不得进入真实物理复放，
    #    绝不把「准备状态」伪装成执行成功，也不得抛未处理异常。
    if verifier is None:
        return _blocked(
            candidate,
            CandidateVerificationError(
                _EXECUTOR_MISSING,
                "Fresh PoC verifier (executor) is not wired; refusing to enter "
                "physical replay without a verifier",
            ),
        )

    # 1. 状态门禁
    if candidate.status not in ALLOWED_ENTRY_STATUSES:
        return _blocked(
            candidate,
            CandidateVerificationError(
                _STATUS_NOT_ALLOWED,
                f"Candidate status '{candidate.status.value}' is not allowed to enter "
                f"verification (allowed: {[s.value for s in ALLOWED_ENTRY_STATUSES]})",
            ),
        )

    # 2. 证据血缘门禁（不伪造无证据支撑的候选）
    if not candidate.evidence_refs:
        return _blocked(
            candidate,
            CandidateVerificationError(
                _MISSING_EVIDENCE,
                "Candidate missing necessary evidence lineage (evidence_refs empty)",
            ),
        )

    # 3. endpoint 匹配门禁
    if endpoint.endpoint_id not in candidate.endpoint_refs:
        return _blocked(
            candidate,
            CandidateVerificationError(
                _ENDPOINT_MISMATCH,
                f"Endpoint '{endpoint.endpoint_id}' does not match any "
                f"Candidate.endpoint_refs {candidate.endpoint_refs}",
            ),
        )

    # 4. PoC 输入门禁（不得伪造 payload / 目标 URL）
    target_url = (poc.target_url or "").strip()
    method = (poc.method or "").strip()
    if not target_url or not method:
        return _blocked(
            candidate,
            CandidateVerificationError(
                _MISSING_POC_INPUT,
                "PoCSpecification lacks required input (target_url / method); "
                "refusing to fabricate payload or target URL",
            ),
        )

    # 全部门禁通过：委托既有验证器执行物理重放（沿用其 scope / RoE）。
    fresh_result = verifier.verify_poc(
        poc=poc,
        invariant=invariant,
        endpoint=endpoint,
    )

    return CandidateVerificationAttempt(
        candidate_fingerprint=candidate.fingerprint,
        evidence_refs=list(candidate.evidence_refs),
        endpoint_refs=list(candidate.endpoint_refs),
        status=_classify(fresh_result),
        verification=fresh_result,
    )


def _classify(result: FreshVerificationResult) -> CandidateVerificationStatus:
    """把验证器实际裁决映射为候选验证状态；绝不把非复现结果当作漏洞确认。"""
    if result.is_reproduced:
        return CandidateVerificationStatus.REPRODUCED
    if result.invariant_evaluation and result.invariant_evaluation.status == "inconclusive":
        return CandidateVerificationStatus.INCONCLUSIVE
    return CandidateVerificationStatus.NOT_REPRODUCED


def _blocked(
    candidate: Candidate,
    error: CandidateVerificationError,
) -> CandidateVerificationAttempt:
    """构造一个未进入真实验证的 BLOCKED 关联对象（保留完整血缘）。"""
    return CandidateVerificationAttempt(
        candidate_fingerprint=candidate.fingerprint,
        evidence_refs=list(candidate.evidence_refs),
        endpoint_refs=list(candidate.endpoint_refs),
        status=CandidateVerificationStatus.BLOCKED,
        verification=None,
        blocked_error=error,
    )
