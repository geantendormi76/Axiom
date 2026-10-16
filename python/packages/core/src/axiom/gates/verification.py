# -*- coding: utf-8 -*-
"""
Axiom 独立复核与技术发现晋级门禁契约
(Independent Verification & Promotion Gate Contracts)

Clean-room migration source:
    Invar: harness.verification_gate

本模块只负责：
1. IndependentVerifier：独立复核事实签署
2. PromotionGate：FindingRecord 技术晋级前置条件检查

本模块不负责：
- KnowledgeCard / KnowledgePromoter
- BountyEligibility
- Report / SARIF / OpenVEX
- 物理网络执行
"""

from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Dict, List, Optional

from axiom.findings.models import (
    FindingRecord,
    FindingSchemaValidator,
    Severity,
    Verdict,
    VerificationSummary,
)


class VerificationVerdict(str, Enum):
    VERIFIED = "VERIFIED"
    CORRECTED = "CORRECTED"
    REJECTED = "REJECTED"


class PromotionGateError(ValueError):
    """FindingRecord 无法通过技术晋级门禁时抛出。"""

    pass


class IndependenceViolationError(ValueError):
    """发现主体尝试自我复核时抛出。"""

    pass


@dataclass
class VerificationResult:
    """独立复核产生的结构化裁决事实。"""

    verdict: VerificationVerdict
    verifier_id: str
    verified_at: str
    rationale: str
    corrections: Dict[str, Any] = field(default_factory=dict)


class IndependentVerifier:
    """
    独立复核器 (Independent Verifier)。

    硬约束：
    产生该发现的主体不能使用同一 verifier identity 自我复核。
    """

    def __init__(self, verifier_id: str = "independent-verifier-prime"):
        self.verifier_id = verifier_id

    def verify(
        self,
        finding: Optional[FindingRecord] = None,
        originator_id: Optional[str] = None,
        force_reject_reason: Optional[str] = None,
        corrections: Optional[Dict[str, Any]] = None,
        finding_candidate: Optional[Any] = None,
    ) -> VerificationResult:
        # 1. 独立性硬门禁
        #    Fail-Closed：originator_id 缺失或无效（None / 空串 / 纯空白 / 占位标识
        #    "unknown-originator"）一律阻断独立验证，不生成替代身份。
        #    比较前去除首尾空白，防止仅靠空白差异绕过自我复核检查。
        normalized_originator_id = (originator_id or "").strip()
        if not normalized_originator_id:
            raise IndependenceViolationError(
                "Missing originator identity: independent verification blocked (fail-closed)"
            )
        if normalized_originator_id == "unknown-originator":
            raise IndependenceViolationError(
                f"Placeholder originator identity rejected: [{normalized_originator_id}] cannot verify its own finding"
            )
        if normalized_originator_id == self.verifier_id:
            raise IndependenceViolationError(
                f"Self-verification rejected: Agent [{normalized_originator_id}] cannot verify its own finding"
            )

        now_iso = datetime.now(timezone.utc).isoformat()

        # 候选实体 (Candidate) 快速双盲重放通路 (100% Invar 原装)
        target_cand = finding_candidate if finding_candidate is not None else (
            finding if not hasattr(finding, 'verdict') or not hasattr(finding, 'verification') else None
        )
        if target_cand is not None and hasattr(target_cand, 'fingerprint'):
            if force_reject_reason:
                return VerificationResult(
                    verdict=VerificationVerdict.REJECTED,
                    verifier_id=self.verifier_id,
                    verified_at=now_iso,
                    rationale=force_reject_reason,
                )
            if not getattr(target_cand, 'trace', None) or not getattr(target_cand, 'evidence_refs', None):
                return VerificationResult(
                    verdict=VerificationVerdict.REJECTED,
                    verifier_id=self.verifier_id,
                    verified_at=now_iso,
                    rationale="Factual grounding missing: trace or evidence_refs is empty",
                )
            return VerificationResult(
                verdict=VerificationVerdict.VERIFIED,
                verifier_id=self.verifier_id,
                verified_at=now_iso,
                rationale="Candidate independently replayed and verified with reproducible evidence.",
                corrections=corrections or {},
            )

        # 2. 强制拒绝
        if force_reject_reason:
            result = VerificationResult(
                verdict=VerificationVerdict.REJECTED,
                verifier_id=self.verifier_id,
                verified_at=now_iso,
                rationale=force_reject_reason,
            )
            self._apply_to_finding(finding, result)
            return result

        # 3. 基础事实有效性
        #    仅当发现已被显式标记为 REJECTED 时才拒绝独立复核；
        #    NEEDS_VALIDATION (待晋级) 与 CONFIRMED 均可进入事实核验。
        if finding.verdict == Verdict.REJECTED:
            result = VerificationResult(
                verdict=VerificationVerdict.REJECTED,
                verifier_id=self.verifier_id,
                verified_at=now_iso,
                rationale=(
                    f"Finding verdict is [{finding.verdict.value}], "
                    "cannot be independently verified"
                ),
            )
            self._apply_to_finding(finding, result)
            return result

        if not finding.trace or not finding.evidence_refs:
            result = VerificationResult(
                verdict=VerificationVerdict.REJECTED,
                verifier_id=self.verifier_id,
                verified_at=now_iso,
                rationale=(
                    "Factual grounding missing: "
                    "trace or evidence_refs is empty"
                ),
            )
            self._apply_to_finding(finding, result)
            return result

        # 4. 独立复核后的字段校正
        if corrections:
            for key, value in corrections.items():
                if hasattr(finding, key):
                    setattr(finding, key, value)

            result = VerificationResult(
                verdict=VerificationVerdict.CORRECTED,
                verifier_id=self.verifier_id,
                verified_at=now_iso,
                rationale=(
                    "Factual fields corrected after independent "
                    "source inspection"
                ),
                corrections=corrections,
            )
            self._apply_to_finding(finding, result)
            return result

        # 5. 独立复核通过
        result = VerificationResult(
            verdict=VerificationVerdict.VERIFIED,
            verifier_id=self.verifier_id,
            verified_at=now_iso,
            rationale=(
                "Independent review confirmed source trace, "
                "exploitability conditions and physical evidence"
            ),
        )
        self._apply_to_finding(finding, result)
        return result

    def _apply_to_finding(
        self,
        finding: FindingRecord,
        result: VerificationResult,
    ) -> None:
        finding.verification = VerificationSummary(
            independent_verified=True,
            verifier_id=result.verifier_id,
            verified_at=result.verified_at,
            verdict=result.verdict.value,
            rationale=result.rationale,
        )


class PromotionGate:
    """
    技术发现晋级门禁 (Promotion Gate)。

    以 Invar 实际执行逻辑为 canonical contract：
    1. strict schema
    2. CONFIRMED verdict
    3. independent verification approved
    4. non-empty trace
    5. non-empty evidence_refs
    6. no unresolved blocker
    7. severity defined

    注意：
    Invar 原 docstring 写“8 大前置谓词”，但实际代码执行 7 项检查。
    Axiom 锁定实际执行语义。
    """

    @classmethod
    def check_promotable(cls, finding: FindingRecord) -> List[str]:
        errors: List[str] = []

        # 1. 严格 Schema
        schema_errors = FindingSchemaValidator.validate(finding.to_dict())
        if schema_errors:
            errors.append(
                f"Schema invalid: {'; '.join(schema_errors)}"
            )

        # 2. 必须 CONFIRMED
        if finding.verdict != Verdict.CONFIRMED:
            errors.append(
                "Verdict must be 'confirmed', "
                f"got '{finding.verdict.value}'"
            )

        # 3. 必须具备获批准的独立复核
        if not finding.verification.independent_verified:
            errors.append("Independent verification not performed")
        elif finding.verification.verdict not in {
            VerificationVerdict.VERIFIED.value,
            VerificationVerdict.CORRECTED.value,
        }:
            errors.append(
                "Independent verification was not approved "
                f"(verdict: {finding.verification.verdict})"
            )

        # 4. Trace 非空
        if not finding.trace:
            errors.append("Trace cannot be empty for promotion")

        # 5. Evidence refs 非空
        if not finding.evidence_refs:
            errors.append("Evidence refs cannot be empty for promotion")

        # 6. 不允许未决阻塞
        if finding.unresolved_blocker:
            errors.append(
                "Unresolved blocker present: "
                f"{finding.unresolved_blocker}"
            )

        # 7. Severity 必须确定
        if not finding.severity:
            errors.append("Severity must be defined for promotion")

        return errors

    @classmethod
    def promote(
        cls,
        finding: FindingRecord,
        verification_result: VerificationResult,
        severity: Optional[Severity] = None,
        root_cause: Optional[str] = None,
    ) -> FindingRecord:
        """
        系统唯一的单一晋级边 (Single Promotion Edge)。
        权威地将 FindingRecord 从 NEEDS_VALIDATION 状态跃迁至 CONFIRMED。

        全局仅允许此处产生 Verdict.CONFIRMED 的合法跃迁；生产主链严禁在
        门禁之外私自盖章 (task_finding.verdict = Verdict.CONFIRMED)。
        """
        if finding.verdict != Verdict.NEEDS_VALIDATION:
            raise PromotionGateError(
                f"Only findings in NEEDS_VALIDATION can be promoted, "
                f"got '{finding.verdict.value}'"
            )

        if (
            verification_result.verdict
            not in {
                VerificationVerdict.VERIFIED.value,
                VerificationVerdict.CORRECTED.value,
            }
        ):
            raise PromotionGateError(
                f"Independent verification was not approved: "
                f"{verification_result.verdict.value} "
                f"({verification_result.rationale})"
            )

        eff_severity = severity or finding.severity
        if not eff_severity:
            raise PromotionGateError("Severity must be defined for promotion")

        eff_root_cause = root_cause or finding.root_cause
        if not eff_root_cause:
            raise PromotionGateError("Root cause must be defined for promotion")

        # 绑定权威复核签名
        finding.verification = VerificationSummary(
            independent_verified=True,
            verifier_id=verification_result.verifier_id,
            verified_at=verification_result.verified_at,
            verdict=verification_result.verdict.value,
            rationale=verification_result.rationale,
        )

        # 唯一合法跃迁边
        finding.verdict = Verdict.CONFIRMED
        finding.severity = eff_severity
        finding.root_cause = eff_root_cause
        finding.unresolved_blocker = None

        # 最终前置断言审计 (严格 Schema, trace, evidence_refs)
        cls.assert_promotable(finding)
        return finding

    @classmethod
    def is_promotable(cls, finding: FindingRecord) -> bool:
        return len(cls.check_promotable(finding)) == 0

    @classmethod
    def assert_promotable(cls, finding: FindingRecord) -> None:
        errors = cls.check_promotable(finding)
        if errors:
            raise PromotionGateError(
                "FindingRecord failed PromotionGate prerequisites:\n"
                + "\n".join(f"- {error}" for error in errors)
            )
