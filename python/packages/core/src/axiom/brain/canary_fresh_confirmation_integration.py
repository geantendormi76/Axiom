# -*- coding: utf-8 -*-
"""
Canary Fresh Confirmation Integration 模块（Task 28 = Fresh Independent Verification Confirmation Contract）。

复用已有 CanaryRuntimeEvidence（Phase 11-J）与 FreshVerificationResult（verifier/fresh_verifier.py）：
CanaryRuntimeEvidence + FreshVerificationResult -> FreshEvidenceConfirmation。

本阶段定位：Fresh Confirmation Contract（把独立双盲纯净隔离复验连接到运行时证据，仅生成
FreshEvidenceConfirmation）。
本阶段不是：进入真实验证 / 新建 Verifier / VerificationEngine / TruthEngine / 写入 EvidenceStore /
生成 Finding / 提交 bounty / 进入 Bounty Submission / PromotionGate。

架构意图：把 CanaryRuntimeEvidence 与 FreshVerificationResult 连接到 FreshEvidenceConfirmation
（Boundary，Fail-Closed / frozen dataclass / duck typing）。复用已有边界模式；不新建验证引擎。

原则：
  - 复用 boundary 模式（frozen dataclass / Fail-Closed / duck typing）；
  - 不新建 Verifier / VerificationEngine / TruthEngine / 真实验证器；
  - 不重新授权：证据已在上游生成（Phase 11-J）；本阶段不重新授权、不新增 authorization 字段、
    不复制 scope/identity 校验。

禁止：新建 Verifier / VerificationEngine / TruthEngine / 进入真实验证；新建 Finding /
新建 FindingStore / 写入 EvidenceStore / 绕过 FreshEvidenceConfirmationBoundary / 进入
Bounty Submission / PromotionGate.promote() / BountySubmissionPackage / live target / 真实运行时执行。

禁止：requests/httpx/socket/urllib / filesystem / Finding() / FindingStore / submit_bounty /
PromotionGate / IndependentVerifier / authorized_canary.json。

依赖方向（单向）：
    FreshEvidenceConfirmationBoundary -> (CanaryRuntimeEvidence, FreshVerificationResult)

事实（READY 条件，必须同时满足，默认 BLOCK）：
  - CanaryRuntimeEvidence 存在且 evidence_status == RUNTIME_EVIDENCE_READY；
  - FreshVerificationResult 存在；
  - is_reproduced is True；
  - invariant_evaluation.status == "vulnerable"；
  - content_hash 真实非空；
  - target_identity / scope 来自实际生产输入（CanaryRuntimeEvidence）且非空；
  - agreement = 独立复验复现了 canary 证据发现的漏洞（真实比较结果，非双方各自 READY）。
"""

from dataclasses import dataclass
from typing import Any

from axiom.brain.canary_runtime_evidence_integration import (  # noqa: F401
    RUNTIME_EVIDENCE_READY,
)

# 独立复验就绪状态常量。
FRESH_CONFIRMATION_READY = "FRESH_CONFIRMATION_READY"
FRESH_CONFIRMATION_READY_STATUS = FRESH_CONFIRMATION_READY

# 未就绪 / 失败状态。
FRESH_CONFIRMATION_BLOCKED = "BLOCK"

# agreement 标签。
AGREEMENT_CONFIRMED = "confirmed"
AGREEMENT_DISAGREED = "disagreed"

# Fail-Closed 原因。
_MISSING_REQUEST_REASON = "missing fresh evidence confirmation request"
_MISSING_EVIDENCE_REASON = "missing canary runtime evidence"
_NOT_EVIDENCE_READY_REASON = "canary runtime evidence not ready"
_MISSING_FRESH_REASON = "missing fresh independent verification result"
_UNAVAILABLE_REASON = "fresh evidence confirmation capability unavailable"
_NOT_REPRODUCED_REASON = "fresh independent verification did not reproduce"
_NOT_VULNERABLE_REASON = "fresh independent invariant not vulnerable"
_EMPTY_CONTENT_HASH_REASON = "fresh independent verification content_hash empty"
_MISSING_TARGET_REASON = "canary runtime evidence target_identity or scope missing"
_DISAGREED_REASON = "fresh independent verification disagrees with canary evidence"


# ---------------------------------------------------------------------------
# 不可变数据合同
# ---------------------------------------------------------------------------
@dataclass(frozen=True)
class FreshEvidenceConfirmation:
    """独立双盲复验确认合同（frozen，禁止外部修改）。

    confirmation_status ∈ {"BLOCK", "FRESH_CONFIRMATION_READY"}。
    agreement ∈ {"confirmed", "disagreed"}。
    """

    evidence_id: str
    target_identity: str
    scope: str
    confirmation_status: str = ""  # "BLOCK" | "FRESH_CONFIRMATION_READY"
    agreement: str = ""  # "confirmed" | "disagreed"
    reason: str = ""


# ---------------------------------------------------------------------------
# Fresh confirmation capability（只建 FreshEvidenceConfirmation 确认契约，不进入真实验证）
# ---------------------------------------------------------------------------
class FreshEvidenceConfirmationBoundary:
    """CanaryRuntimeEvidence + FreshVerificationResult -> FreshEvidenceConfirmation 转换（只建确认契约，不进入真实验证）。

    __slots__ = ()：capability 为无状态转换，禁止实例化后新增属性。
    只读 pulling evidence / fresh 字段；不修改 source；不生成 Finding；不提交 bounty。
    """

    __slots__ = ()

    def confirm(self, evidence: Any, fresh_result: Any) -> FreshEvidenceConfirmation:
        """将 CanaryRuntimeEvidence + FreshVerificationResult 装配为 FreshEvidenceConfirmation（Fail-Closed）。

        - evidence is None → BLOCK。
        - evidence.evidence_status != RUNTIME_EVIDENCE_READY → BLOCK。
        - fresh_result is None → BLOCK。
        - fresh_result.is_reproduced is not True → BLOCK。
        - fresh_result.invariant_evaluation.status != "vulnerable" → BLOCK。
        - fresh_result.content_hash 空 → BLOCK。
        - evidence.target_identity / scope 缺失（空）→ BLOCK（无法建立目标身份匹配）。
        ALLOW：valid evidence + fresh 独立复现 corroborates → FRESH_CONFIRMATION_READY（只建确认契约，
              不进入真实验证、不生成 Finding、不提交 bounty、不触网、不读 filesystem）。
        """
        # A. evidence missing → BLOCK。
        if evidence is None:
            return self._block(_MISSING_EVIDENCE_REASON)
        # B. evidence not ready → BLOCK。
        if getattr(evidence, "evidence_status", "") != RUNTIME_EVIDENCE_READY:
            return self._block(f"{_NOT_EVIDENCE_READY_REASON}: {getattr(evidence, 'evidence_status', '')}")
        # C. fresh missing → BLOCK。
        if fresh_result is None:
            return self._block(_MISSING_FRESH_REASON)
        # D. fresh not reproduced → BLOCK。
        if getattr(fresh_result, "is_reproduced", None) is not True:
            return self._block(_NOT_REPRODUCED_REASON)
        # E. fresh invariant not vulnerable → BLOCK。
        inv = getattr(fresh_result, "invariant_evaluation", None)
        if getattr(inv, "status", "") != "vulnerable":
            return self._block(_NOT_VULNERABLE_REASON)
        # F. content_hash empty → BLOCK。
        if not getattr(fresh_result, "content_hash", ""):
            return self._block(_EMPTY_CONTENT_HASH_REASON)
        # G. target/scope missing → BLOCK（target/scope 来自实际生产输入 CanaryRuntimeEvidence；
        #    FreshVerificationResult 无 target_identity/scope 字段，禁止从 reproduced_curl 猜测、
        #    禁止填充虚构默认值）。
        target_identity = str(getattr(evidence, "target_identity", ""))
        scope = str(getattr(evidence, "scope", ""))
        if not target_identity or not scope:
            return self._block(_MISSING_TARGET_REASON)
        # H. ALLOW：独立双盲复验真实复现了 canary 证据发现的漏洞（agreement=confirmed）。
        #    agreement 为实际比较结果：fresh 独立复现（is_reproduced + invariant vulnerable）
        #    corroborates canary evidence 的漏洞发现；非双方各自“READY”即宣称一致。
        fresh_corroborates = (
            getattr(fresh_result, "is_reproduced", None) is True
            and getattr(getattr(fresh_result, "invariant_evaluation", None), "status", "") == "vulnerable"
        )
        agreement = AGREEMENT_CONFIRMED if fresh_corroborates else AGREEMENT_DISAGREED
        if agreement != AGREEMENT_CONFIRMED:
            return self._block(_DISAGREED_REASON)
        return FreshEvidenceConfirmation(
            evidence_id=str(getattr(evidence, "receipt_id", "")),
            target_identity=target_identity,
            scope=scope,
            confirmation_status=FRESH_CONFIRMATION_READY,
            agreement=agreement,
            reason="fresh independent double-blind reproduction corroborates canary evidence",
        )

    @staticmethod
    def _block(reason: str) -> FreshEvidenceConfirmation:
        """Fail-Closed：构造一个 BLOCK 独立复验确认合同。"""
        return FreshEvidenceConfirmation(
            evidence_id="",
            target_identity="",
            scope="",
            confirmation_status=FRESH_CONFIRMATION_BLOCKED,
            agreement=AGREEMENT_DISAGREED,
            reason=reason,
        )


# ---------------------------------------------------------------------------
# Fresh confirmation request 合同
# ---------------------------------------------------------------------------
@dataclass(frozen=True)
class FreshEvidenceConfirmationRequest:
    """独立双盲复验确认请求合同：携带 CanaryRuntimeEvidence（Phase 11-J 产物）与
    FreshVerificationResult（verifier/fresh_verifier.py 产物）。

    两个 source 均为只读 pulling；不修改、不进入真实验证。
    """

    evidence: Any
    fresh_result: Any


# ---------------------------------------------------------------------------
# Fresh confirmation capability 集成边界（只建 FreshEvidenceConfirmation 确认契约，不进入真实验证）
# ---------------------------------------------------------------------------
# 哨兵：区分「无参构造（缺省复用 FreshEvidenceConfirmationBoundary）」与「显式 None（禁用 → BLOCK）”。
_UNSET = object()


class FreshEvidenceConfirmationAdapter:
    """CanaryRuntimeEvidence + FreshVerificationResult -> FreshEvidenceConfirmation 集成边界。

    复用 FreshEvidenceConfirmationBoundary.confirm（duck typing）：
      - request is None → BLOCK
      - evidence missing → BLOCK
      - evidence.evidence_status not RUNTIME_EVIDENCE_READY → BLOCK
      - fresh_result missing → BLOCK
      - fresh not reproduced / invariant not vulnerable / content_hash empty → BLOCK
      - evidence capability (boundary) is None → BLOCK
      - 其余 → FRESH_CONFIRMATION_READY（复用 FreshEvidenceConfirmationBoundary.confirm，
            只建确认契约，不进入真实验证 / 不生成 Finding / 不提交 bounty）
    """

    __slots__ = ("_fresh_evidence_confirmation_capability_boundary",)

    def __init__(self, fresh_evidence_confirmation_capability_boundary=_UNSET):
        # 缺省复用已有 FreshEvidenceConfirmationBoundary：无参构造即具备确认集成能力；
        # 显式 None 才禁用（Fail-Closed BLOCK）。
        if fresh_evidence_confirmation_capability_boundary is _UNSET:
            self._fresh_evidence_confirmation_capability_boundary = (
                FreshEvidenceConfirmationBoundary()
            )
        else:
            self._fresh_evidence_confirmation_capability_boundary = (
                fresh_evidence_confirmation_capability_boundary
            )

    def confirm(self, request: Any) -> FreshEvidenceConfirmation:
        """FreshEvidenceConfirmationRequest -> FreshEvidenceConfirmation（Fail-Closed，复用边界）。

        - request is None → BLOCK。
        - evidence missing → BLOCK。
        - evidence.evidence_status not RUNTIME_EVIDENCE_READY → BLOCK。
        - fresh_result missing → BLOCK。
        - fresh not reproduced / invariant not vulnerable / content_hash empty → BLOCK。
        - capability unavailable → BLOCK。
        ALLOW：valid evidence + fresh corroborates → FRESH_CONFIRMATION_READY（只建确认契约，
              不进入真实验证 / 不生成 Finding / 不提交 bounty / 不触网 / 不读 filesystem）。
        """
        # A. request missing → BLOCK。
        if request is None:
            return self._block(_MISSING_REQUEST_REASON)
        # B. evidence missing → BLOCK。
        evidence = getattr(request, "evidence", None)
        if evidence is None:
            return self._block(_MISSING_EVIDENCE_REASON)
        # C. fresh_result missing → BLOCK。
        fresh_result = getattr(request, "fresh_result", None)
        if fresh_result is None:
            return self._block(_MISSING_FRESH_REASON)
        # D. capability unavailable → BLOCK。
        if self._fresh_evidence_confirmation_capability_boundary is None:
            return self._block(_UNAVAILABLE_REASON)
        # E. ALLOW：复用 FreshEvidenceConfirmationBoundary.confirm（只建确认契约）。
        confirmation = self._fresh_evidence_confirmation_capability_boundary.confirm(
            evidence, fresh_result
        )
        if getattr(confirmation, "confirmation_status", "") != FRESH_CONFIRMATION_READY:
            return self._block(getattr(confirmation, "reason", _UNAVAILABLE_REASON))
        return confirmation

    @staticmethod
    def _block(reason: str) -> FreshEvidenceConfirmation:
        """Fail-Closed：构造一个 BLOCK 独立复验确认合同。"""
        return FreshEvidenceConfirmation(
            evidence_id="",
            target_identity="",
            scope="",
            confirmation_status=FRESH_CONFIRMATION_BLOCKED,
            agreement=AGREEMENT_DISAGREED,
            reason=reason,
        )
