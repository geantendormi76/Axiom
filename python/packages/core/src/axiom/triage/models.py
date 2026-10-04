# -*- coding: utf-8 -*-
"""
Axiom 神经分流推演数据模型契约 (Neural Triage Models)
"""

from __future__ import annotations

import math
from dataclasses import asdict, dataclass, field
from typing import Any, Dict, List, Optional


def compute_entropy(probs: List[float]) -> float:
    """计算离散概率分布的香农信息熵 (Shannon Entropy)"""
    if not probs:
        return 0.0
    entropy = 0.0
    eps = 1e-12
    for p in probs:
        if p > eps:
            entropy -= p * math.log(p)
    return round(entropy, 4)


@dataclass(frozen=True)
class NeuralPrediction:
    """单端点神经双正交头推演结果实体"""
    endpoint_id: str
    impact_score: float
    sensitivity_score: float
    impact_probs: List[float] = field(default_factory=list)
    sensitivity_probs: List[float] = field(default_factory=list)
    impact_entropy: float = 0.0
    sensitivity_entropy: float = 0.0
    elapsed_ms: float = 0.0
    provenance: str = "axiom-onnx-neural-v1"

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)

    @classmethod
    def create(
        cls,
        endpoint_id: str,
        impact_score: float,
        sensitivity_score: float,
        impact_probs: List[float],
        sensitivity_probs: List[float],
        elapsed_ms: float = 0.0,
        provenance: str = "axiom-onnx-neural-v1",
    ) -> NeuralPrediction:
        imp_ent = compute_entropy(impact_probs)
        sens_ent = compute_entropy(sensitivity_probs)
        return cls(
            endpoint_id=endpoint_id,
            impact_score=round(impact_score, 4),
            sensitivity_score=round(sensitivity_score, 4),
            impact_probs=impact_probs,
            sensitivity_probs=sensitivity_probs,
            impact_entropy=imp_ent,
            sensitivity_entropy=sens_ent,
            elapsed_ms=round(elapsed_ms, 2),
            provenance=provenance,
        )
