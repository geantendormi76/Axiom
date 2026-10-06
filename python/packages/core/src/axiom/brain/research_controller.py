# -*- coding: utf-8 -*-
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional, Set

class ResearchAction(str, Enum):
    RUN_EXPERIMENT = "RUN_EXPERIMENT"
    STOP = "STOP"

@dataclass
class CandidateAction:
    variant_id: str
    @classmethod
    def from_prioritized(cls, exp: Any) -> "CandidateAction":
        return cls(variant_id=exp.variant.variant_id)

@dataclass
class ControlPlaneConfig:
    max_reason_length: int = 500
    max_llm_attempts: int = 1
    max_decisions: int = 12

@dataclass
class ResearchControlState:
    current_status: str = "EXECUTING"
    tried_variants: Set[str] = field(default_factory=set)
    last_observation_summary: str = ""

@dataclass
class ControlPlaneDecision:
    action: ResearchAction
    target_id: Optional[str] = None

class ResearchController:
    """轻量级控制面存根 (满足类型签名)"""
    def __init__(self, max_reason_length: int = 500, max_llm_attempts: int = 1):
        pass
    def decide(self, candidates: List[CandidateAction], state: ResearchControlState, llm_provider: Optional[Any] = None, emit: Optional[Any] = None) -> ControlPlaneDecision:
        return ControlPlaneDecision(action=ResearchAction.STOP)
