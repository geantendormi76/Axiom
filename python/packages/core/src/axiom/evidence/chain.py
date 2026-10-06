# -*- coding: utf-8 -*-
from __future__ import annotations
from dataclasses import asdict, dataclass, field
from enum import Enum
from typing import Any, Dict, Optional

from axiom.oracle.denial import DenialObservation
from axiom.oracle.semantic import SemanticEquivalenceResult
from axiom.oracle.transform import TransformationVariant


class EvidenceVerdict(str, Enum):
    CONFIRMED = "CONFIRMED"
    CANDIDATE = "CANDIDATE"
    INCONCLUSIVE = "INCONCLUSIVE"
    REJECTED = "REJECTED"
    RATE_LIMITED = "RATE_LIMITED"
    TRANSPORT_FAILED = "TRANSPORT_FAILED"
    OUT_OF_SCOPE = "OUT_OF_SCOPE"


@dataclass
class ReplayRecord:
    total_replays: int
    successful_replays: int
    is_stable: bool
    reproduced_status_codes: list[int] = field(default_factory=list)
    rationale: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class EvidenceChain:
    chain_id: str
    target_domain: str
    is_scope_verified: bool
    baseline_observation: DenialObservation
    applied_variant: TransformationVariant
    candidate_observation: DenialObservation
    semantic_result: SemanticEquivalenceResult
    security_invariant_violated: bool
    invariant_rationale: str
    replay_record: Optional[ReplayRecord] = None
    independent_verified: bool = False
    verifier_id: Optional[str] = None
    verdict: EvidenceVerdict = EvidenceVerdict.CANDIDATE
    verdict_rationale: str = ""
    poc_code: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "chain_id": self.chain_id,
            "target_domain": self.target_domain,
            "is_scope_verified": self.is_scope_verified,
            "baseline_observation": self.baseline_observation.to_dict(),
            "applied_variant": self.applied_variant.to_dict(),
            "candidate_observation": self.candidate_observation.to_dict(),
            "semantic_result": self.semantic_result.to_dict(),
            "security_invariant_violated": self.security_invariant_violated,
            "invariant_rationale": self.invariant_rationale,
            "replay_record": self.replay_record.to_dict() if self.replay_record else None,
            "independent_verified": self.independent_verified,
            "verifier_id": self.verifier_id,
            "verdict": self.verdict.value,
            "verdict_rationale": self.verdict_rationale,
            "poc_code": self.poc_code,
        }
