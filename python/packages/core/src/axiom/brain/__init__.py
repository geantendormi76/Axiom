"""Axiom 认知大脑、威胁模型、假说推演与授权门禁模块 (Brain & Reasoning Layer)"""

from axiom.brain.scope import (
    OutOfScopeError,
    ResearchScope,
    RoEBoundaryViolationError,
    RoEEnforcementGate,
)
from axiom.brain.threat_model import AttackerProfile, ThreatModel
from axiom.brain.hypothesis import (
    Hypothesis,
    HypothesisEngine,
    InvariantEvaluation,
    ResearchCase,
    SecurityInvariant,
)

__all__ = [
    "ResearchScope",
    "OutOfScopeError",
    "RoEBoundaryViolationError",
    "RoEEnforcementGate",
    "AttackerProfile",
    "ThreatModel",
    "Hypothesis",
    "SecurityInvariant",
    "InvariantEvaluation",
    "ResearchCase",
    "HypothesisEngine",
]
