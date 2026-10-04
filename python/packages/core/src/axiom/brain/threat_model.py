# -*- coding: utf-8 -*-
"""
Axiom 权威威胁模型一级契约 (Canonical Threat Model) (100% Invar 原装)
"""

from __future__ import annotations

import copy
from dataclasses import asdict, dataclass, field
from typing import Any, Dict, List, Optional

from axiom.brain.hypothesis import Hypothesis, SecurityInvariant


@dataclass(frozen=True)
class AttackerProfile:
    """攻击者身份与主体画像"""
    role: str
    token_ref: Optional[str] = None
    description: str = ""
    capabilities: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> AttackerProfile:
        return cls(**data)


@dataclass
class ThreatModel:
    """
    Invar 权威威胁模型一级契约 (Canonical Threat Model)
    对标 Anthropic Reference Harness 与 Strix 黄金标准，
    在任何 Agent 扫描与假说推演之前，确立目标系统攻击面、主体凭据、信任边界与安全不变量底线。
    """
    model_id: str
    title: str
    attacker: AttackerProfile
    assets: List[str] = field(default_factory=list)
    trust_boundaries: List[str] = field(default_factory=list)
    entrypoints: List[str] = field(default_factory=list)
    expected_controls: List[str] = field(default_factory=list)
    invariants: List[SecurityInvariant] = field(default_factory=list)
    metadata: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "model_id": self.model_id,
            "title": self.title,
            "attacker": self.attacker.to_dict(),
            "assets": list(self.assets),
            "trust_boundaries": list(self.trust_boundaries),
            "entrypoints": list(self.entrypoints),
            "expected_controls": list(self.expected_controls),
            "invariants": [
                {
                    "invariant_type": inv.invariant_type,
                    "statement": inv.statement,
                }
                for inv in self.invariants
            ],
            "metadata": dict(self.metadata),
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "ThreatModel":
        data_copy = dict(data)
        raw_attacker = data_copy.get("attacker", {})
        data_copy["attacker"] = (
            AttackerProfile.from_dict(raw_attacker)
            if isinstance(raw_attacker, dict)
            else raw_attacker
        )
        data_copy["invariants"] = [
            SecurityInvariant(**inv) if isinstance(inv, dict) else inv
            for inv in data_copy.get("invariants", [])
        ]
        return cls(**data_copy)

    def validate(self) -> List[str]:
        """断言威胁模型核心结构合法性与完备性"""
        errors = []
        if not self.model_id or not str(self.model_id).strip():
            errors.append("ThreatModel model_id cannot be empty")
        if not self.title or not str(self.title).strip():
            errors.append("ThreatModel title cannot be empty")
        if not self.attacker or not self.attacker.role:
            errors.append("ThreatModel attacker role must be specified")
        if not self.assets:
            errors.append("ThreatModel must specify at least one protected asset")
        if not self.trust_boundaries:
            errors.append("ThreatModel must define at least one trust boundary")
        return errors

    def derive_hypothesis(
        self,
        hypothesis_id: str,
        statement: str,
        rationale: str = "",
    ) -> Hypothesis:
        """从当前威胁模型受控派生出标准的科研假说，建立明确溯源依据"""
        prefix = f"[ThreatModel: {self.model_id}] (Attacker: {self.attacker.role})"
        full_rationale = f"{prefix} {rationale}".strip()
        return Hypothesis(
            hypothesis_id=hypothesis_id,
            statement=statement,
            rationale=full_rationale,
            status="PROPOSED",
        )
