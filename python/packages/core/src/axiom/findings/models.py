from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from enum import Enum
import hashlib
import re
from typing import Any, Dict, List, Optional, Set


class CandidateStatus(str, Enum):
    PROPOSED = "proposed"
    VALIDATING = "validating"
    SUPPORTED = "supported"
    REJECTED = "rejected"
    INCONCLUSIVE = "inconclusive"


@dataclass(frozen=True)
class CanonicalFactors:
    """决定漏洞根本原因的正交规范因子。"""

    attack_class: str
    boundary: str
    sink_component: str
    missing_control: str

    def to_canonical_string(self) -> str:
        def clean(value: str) -> str:
            normalized = value.strip().lower()
            return re.sub(r"[^a-z0-9_-]+", "_", normalized)

        return (
            f"{clean(self.attack_class)}:"
            f"{clean(self.boundary)}:"
            f"{clean(self.sink_component)}:"
            f"{clean(self.missing_control)}"
        )


@dataclass(frozen=True)
class CandidateFingerprint:
    """跨 Hunter、端点与轮次稳定的确定性候选漏洞根因指纹。"""

    value: str
    algorithm: str = "v1-canonical-factors"
    canonical_factors: Dict[str, str] = field(default_factory=dict)

    @classmethod
    def from_factors(cls, factors: CanonicalFactors) -> "CandidateFingerprint":
        canonical_string = factors.to_canonical_string()
        digest = hashlib.sha256(canonical_string.encode("utf-8")).hexdigest()[:16]
        attack_class = re.sub(
            r"[^a-z0-9_-]+",
            "_",
            factors.attack_class.lower(),
        )
        sink_component = re.sub(
            r"[^a-z0-9_-]+",
            "_",
            factors.sink_component.lower(),
        )
        value = f"fp:{attack_class}:{sink_component}:{digest}"
        return cls(
            value=value,
            algorithm="v1-canonical-factors",
            canonical_factors=asdict(factors),
        )

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "CandidateFingerprint":
        return cls(**data)


@dataclass
class TraceStep:
    """程序切片调用与数据流追溯步。"""

    step_type: str
    file_path: str
    line: int
    scope: str
    description: str


@dataclass
class Condition:
    """触发漏洞的必要前置条件与约束。"""

    condition_id: str
    description: str
    satisfied: bool = False


@dataclass
class ExecutionRecord:
    """微观物理发包与响应事实摘要。"""

    status_code: int
    method: str
    url: str
    observed_payload: Dict[str, Any] = field(default_factory=dict)
    response_summary: str = ""
    evidence_ref: str = ""


@dataclass
class Remediation:
    """安全治理指引与修复建议。"""

    summary: str
    guidance: str


@dataclass
class VerificationSummary:
    """独立第三方复核状态与摘要事实。"""

    independent_verified: bool = False
    verifier_id: Optional[str] = None
    verified_at: Optional[str] = None
    verdict: Optional[str] = None
    rationale: str = ""


@dataclass
class FindingProvenance:
    """发现事实的生成与源环境血统。"""

    run_id: str
    created_at: str = field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat()
    )
    source_hash: Optional[str] = None


@dataclass
class Candidate:
    """尚处于假说与证据验证期的候选安全漏洞实体。"""

    fingerprint: CandidateFingerprint
    title: str
    description: str = ""
    claimed_root_cause: str = ""
    endpoint_refs: List[str] = field(default_factory=list)
    hypothesis_refs: List[str] = field(default_factory=list)
    coverage_refs: List[str] = field(default_factory=list)
    trace: List[TraceStep] = field(default_factory=list)
    evidence_refs: List[str] = field(default_factory=list)
    conditions: List[Condition] = field(default_factory=list)
    status: CandidateStatus = CandidateStatus.PROPOSED
    metadata: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        data = asdict(self)
        data["status"] = self.status.value
        return data

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "Candidate":
        data_copy = dict(data)
        data_copy["status"] = CandidateStatus(data_copy["status"])
        data_copy["fingerprint"] = CandidateFingerprint.from_dict(
            data_copy["fingerprint"]
        )
        data_copy["trace"] = [
            TraceStep(**step) if isinstance(step, dict) else step
            for step in data_copy.get("trace", [])
        ]
        data_copy["conditions"] = [
            Condition(**condition) if isinstance(condition, dict) else condition
            for condition in data_copy.get("conditions", [])
        ]
        return cls(**data_copy)

    def to_finding_record(
        self,
        run_id: str = "RUN-UNKNOWN",
        verdict: Optional[Verdict] = None,
        severity: Optional[Severity] = None,
        poc_code: Optional[str] = None,
        verification_summary: Optional[Any] = None,
        evidence_refs: Optional[List[str]] = None,
    ) -> "FindingRecord":
        v_summary = VerificationSummary(independent_verified=False)
        if verification_summary is not None:
            if isinstance(verification_summary, VerificationSummary):
                v_summary = verification_summary
            else:
                v_verdict = getattr(verification_summary, "verdict", None)
                v_verdict_str = v_verdict.value if hasattr(v_verdict, "value") else str(v_verdict) if v_verdict else None
                v_summary = VerificationSummary(
                    independent_verified=True,
                    verifier_id=getattr(verification_summary, "verifier_id", "verifier-prime"),
                    verified_at=getattr(verification_summary, "verified_at", datetime.now(timezone.utc).isoformat()),
                    verdict=v_verdict_str,
                    rationale=getattr(verification_summary, "rationale", ""),
                )
        eff_verdict = Verdict.NEEDS_VALIDATION if verdict is None else verdict
        finding = FindingRecord.from_candidate(
            candidate=self,
            run_id=run_id,
            verdict=eff_verdict,
            severity=severity,
            poc_code=poc_code,
            evidence_refs=evidence_refs,
        )
        finding.verification = v_summary
        return finding


class CandidateConsolidator:
    """多 Hunter / 多端点候选指纹去重聚类合并器。"""

    @staticmethod
    def consolidate(candidates: List[Candidate]) -> List[Candidate]:
        if not candidates:
            return []

        grouped: Dict[str, List[Candidate]] = {}
        for candidate in candidates:
            grouped.setdefault(candidate.fingerprint.value, []).append(candidate)

        consolidated: List[Candidate] = []

        for group in grouped.values():
            primary = group[0]

            merged_endpoints = sorted(
                {
                    endpoint
                    for candidate in group
                    for endpoint in candidate.endpoint_refs
                }
            )
            merged_hypotheses = sorted(
                {
                    hypothesis
                    for candidate in group
                    for hypothesis in candidate.hypothesis_refs
                }
            )
            merged_coverage = sorted(
                {
                    coverage
                    for candidate in group
                    for coverage in candidate.coverage_refs
                }
            )
            merged_evidence = sorted(
                {
                    evidence
                    for candidate in group
                    for evidence in candidate.evidence_refs
                }
            )

            seen_steps: Set[tuple[str, str, int, str]] = set()
            merged_trace: List[TraceStep] = []

            for candidate in group:
                for step in candidate.trace:
                    key = (
                        step.step_type,
                        step.file_path,
                        step.line,
                        step.scope,
                    )
                    if key not in seen_steps:
                        seen_steps.add(key)
                        merged_trace.append(step)

            seen_conditions: Set[str] = set()
            merged_conditions: List[Condition] = []

            for candidate in group:
                for condition in candidate.conditions:
                    if condition.condition_id not in seen_conditions:
                        seen_conditions.add(condition.condition_id)
                        merged_conditions.append(condition)

            resolved_status = primary.status

            if any(
                candidate.status == CandidateStatus.SUPPORTED
                for candidate in group
            ):
                resolved_status = CandidateStatus.SUPPORTED
            elif any(
                candidate.status == CandidateStatus.VALIDATING
                for candidate in group
            ):
                resolved_status = CandidateStatus.VALIDATING

            consolidated.append(
                Candidate(
                    fingerprint=primary.fingerprint,
                    title=primary.title,
                    description=primary.description,
                    claimed_root_cause=primary.claimed_root_cause,
                    endpoint_refs=merged_endpoints,
                    hypothesis_refs=merged_hypotheses,
                    coverage_refs=merged_coverage,
                    trace=merged_trace,
                    evidence_refs=merged_evidence,
                    conditions=merged_conditions,
                    status=resolved_status,
                    metadata=dict(primary.metadata),
                )
            )

        return consolidated


class FindingSchemaError(ValueError):
    """FindingRecord 结构或语义违背严格 Schema 契约时抛出。"""


class Verdict(str, Enum):
    CONFIRMED = "confirmed"
    NEEDS_VALIDATION = "needs_validation"
    REJECTED = "rejected"


class Severity(str, Enum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"


class Confidence(str, Enum):
    CONFIRMED = "confirmed"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


@dataclass
class FindingRecord:
    """权威结构化安全发现记录。"""

    finding_id: str
    verdict: Verdict
    fingerprint: str
    title: str
    description: str

    root_cause: Optional[str] = None
    claimed_root_cause: Optional[str] = None
    intended_behavior: Optional[str] = None
    rejection_reason: Optional[str] = None
    unresolved_blocker: Optional[str] = None

    trace: List[TraceStep] = field(default_factory=list)
    conditions: List[Condition] = field(default_factory=list)
    execution: Optional[ExecutionRecord] = None

    endpoint_refs: List[str] = field(default_factory=list)
    coverage_refs: List[str] = field(default_factory=list)
    hypothesis_refs: List[str] = field(default_factory=list)
    evidence_refs: List[str] = field(default_factory=list)

    severity: Optional[Severity] = None
    confidence: Confidence = Confidence.MEDIUM
    remediation: Optional[Remediation] = None
    poc_code: Optional[str] = None

    verification: VerificationSummary = field(
        default_factory=VerificationSummary
    )
    provenance: FindingProvenance = field(
        default_factory=lambda: FindingProvenance(run_id="unknown")
    )

    def to_dict(self) -> Dict[str, Any]:
        data = asdict(self)
        data["verdict"] = self.verdict.value
        data["severity"] = self.severity.value if self.severity else None
        data["confidence"] = self.confidence.value
        return data

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "FindingRecord":
        data_copy = dict(data)
        data_copy["verdict"] = Verdict(data_copy["verdict"])
        data_copy["severity"] = (
            Severity(data_copy["severity"])
            if data_copy.get("severity")
            else None
        )
        data_copy["confidence"] = Confidence(data_copy["confidence"])
        data_copy["trace"] = [
            TraceStep(**step) if isinstance(step, dict) else step
            for step in data_copy.get("trace", [])
        ]
        data_copy["conditions"] = [
            Condition(**condition) if isinstance(condition, dict) else condition
            for condition in data_copy.get("conditions", [])
        ]

        if data_copy.get("execution"):
            data_copy["execution"] = ExecutionRecord(
                **data_copy["execution"]
            )

        if data_copy.get("remediation"):
            data_copy["remediation"] = Remediation(
                **data_copy["remediation"]
            )

        if data_copy.get("verification"):
            data_copy["verification"] = VerificationSummary(
                **data_copy["verification"]
            )

        if data_copy.get("provenance"):
            data_copy["provenance"] = FindingProvenance(
                **data_copy["provenance"]
            )

        return cls(**data_copy)

    @classmethod
    def from_candidate(
        cls,
        candidate: Candidate,
        run_id: str = "RUN-UNKNOWN",
        verdict: Verdict = Verdict.NEEDS_VALIDATION,
        severity: Optional[Severity] = None,
        root_cause: Optional[str] = None,
        intended_behavior: Optional[str] = None,
        execution: Optional[ExecutionRecord] = None,
        remediation: Optional[Remediation] = None,
        rejection_reason: Optional[str] = None,
        unresolved_blocker: Optional[str] = None,
        evidence_refs: Optional[List[str]] = None,
        poc_code: Optional[str] = None,
    ) -> "FindingRecord":
        effective_evidence = (
            candidate.evidence_refs
            if evidence_refs is None
            else evidence_refs
        )

        effective_severity = (
            severity if verdict == Verdict.CONFIRMED else None
        )

        effective_root_cause = (
            (
                candidate.claimed_root_cause
                if root_cause is None
                else root_cause
            )
            if verdict == Verdict.CONFIRMED
            else root_cause
        )

        return cls(
            finding_id=f"FINDING-{candidate.fingerprint.value}",
            verdict=verdict,
            fingerprint=candidate.fingerprint.value,
            title=candidate.title,
            description=candidate.description,
            claimed_root_cause=candidate.claimed_root_cause,
            root_cause=effective_root_cause,
            intended_behavior=intended_behavior,
            rejection_reason=rejection_reason,
            unresolved_blocker=unresolved_blocker,
            trace=list(candidate.trace),
            conditions=list(candidate.conditions),
            execution=execution,
            endpoint_refs=list(candidate.endpoint_refs),
            coverage_refs=list(candidate.coverage_refs),
            hypothesis_refs=list(candidate.hypothesis_refs),
            evidence_refs=list(effective_evidence),
            severity=effective_severity,
            confidence=(
                Confidence.CONFIRMED
                if verdict == Verdict.CONFIRMED
                else Confidence.LOW
            ),
            remediation=remediation,
            provenance=FindingProvenance(run_id=run_id),
            poc_code=poc_code,
        )


class FindingSchemaValidator:
    """权威 FindingRecord Schema 验证门禁。"""

    @staticmethod
    def validate(record_dict: Dict[str, Any]) -> List[str]:
        errors: List[str] = []

        required_keys = [
            "finding_id",
            "verdict",
            "fingerprint",
            "title",
            "description",
        ]

        for key in required_keys:
            if not record_dict.get(key):
                errors.append(f"Missing required field: [{key}]")

        verdict_string = record_dict.get("verdict")

        if verdict_string not in {
            verdict.value for verdict in Verdict
        }:
            errors.append(
                f"Invalid verdict [{verdict_string}]. "
                f"Allowed: {[verdict.value for verdict in Verdict]}"
            )
            return errors

        verdict = Verdict(verdict_string)

        if verdict == Verdict.NEEDS_VALIDATION:
            if record_dict.get("severity") is not None:
                errors.append(
                    "Schema violation: [needs_validation] "
                    "records must NOT have severity"
                )

            if not record_dict.get("unresolved_blocker"):
                errors.append(
                    "Schema violation: [needs_validation] "
                    "records must specify unresolved_blocker"
                )

        elif verdict == Verdict.CONFIRMED:
            if not record_dict.get("severity"):
                errors.append(
                    "Schema violation: [confirmed] "
                    "records MUST specify severity"
                )

            if not record_dict.get("root_cause"):
                errors.append(
                    "Schema violation: [confirmed] "
                    "records MUST specify root_cause"
                )

            if not record_dict.get("trace"):
                errors.append(
                    "Schema violation: [confirmed] "
                    "records MUST provide non-empty trace"
                )

            if not record_dict.get("evidence_refs"):
                errors.append(
                    "Schema violation: [confirmed] "
                    "records MUST reference at least one evidence"
                )

        elif verdict == Verdict.REJECTED:
            if not record_dict.get("rejection_reason"):
                errors.append(
                    "Schema violation: [rejected] "
                    "records MUST specify rejection_reason"
                )

        for index, step in enumerate(record_dict.get("trace", [])):
            file_path = (
                step.get("file_path", "")
                if isinstance(step, dict)
                else getattr(step, "file_path", "")
            )

            if (
                file_path.startswith("/")
                or file_path.startswith("\\")
                or re.match(r"^[a-zA-Z]:", file_path)
            ):
                errors.append(
                    f"Schema violation: trace[{index}] file_path "
                    f"'{file_path}' must be repository-relative, "
                    f"not absolute"
                )

        return errors

    @classmethod
    def assert_valid(cls, record_dict: Dict[str, Any]) -> None:
        errors = cls.validate(record_dict)

        if errors:
            raise FindingSchemaError(
                "FindingRecord failed strict schema validation:\n"
                + "\n".join(errors)
            )
