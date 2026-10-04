# -*- coding: utf-8 -*-
"""
Axiom 跨语言研究任务契约 (Research Task Contract)
100% 契合 Rust crates/core::ResearchTask 强类型序列化规范。
"""

from __future__ import annotations

import re
from dataclasses import asdict, dataclass, field
from typing import Any, Dict, List, Optional

from axiom.ast.models import EndpointIR


def _extract_subsystem(path: str) -> str:
    """从 URI 路径提取一级主业务子系统名"""
    parts = [p for p in path.strip("/").split("/") if p and not p.startswith("v")]
    raw_sub = parts[1] if (len(parts) > 1 and parts[0] == "api") else (parts[0] if parts else "root")
    return re.sub(r"[^a-zA-Z0-9_-]+", "_", raw_sub).strip("_") or "root"


@dataclass
class ResearchTask:
    """
    符合 Rust 跨语言交互的科研任务契约实体
    """
    task_id: str
    endpoint_id: str
    coverage_id: str
    hypothesis_id: Optional[str]
    profile: str
    method: str
    path: str
    extracted_params: List[str] = field(default_factory=list)
    tags: List[str] = field(default_factory=list)
    risk_score: float = 0.0
    priority: str = "P2"
    source_file: Optional[str] = None
    line: Optional[int] = None

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)

    def to_rust_task_dict(self) -> Dict[str, Any]:
        """收敛为 Rust orchestrator 所需的纯净精简字典，杜绝 IPC 冗余"""
        return {
            "task_id": self.task_id,
            "endpoint_id": self.endpoint_id,
            "coverage_id": self.coverage_id,
            "hypothesis_id": self.hypothesis_id,
            "profile": self.profile,
            "method": self.method,
            "path": self.path,
        }

    @classmethod
    def from_endpoint(
        cls,
        endpoint: EndpointIR,
        priority: Optional[str] = None,
    ) -> ResearchTask:
        """从已评分的 EndpointIR 确定性装配标准 ResearchTask"""
        subsystem = _extract_subsystem(endpoint.path)
        tags = set(endpoint.tags)

        # 假说与 Profile 策略路由
        if "destructive" in tags:
            hypothesis_id = "H-DESTRUCT-1"
            profile = "destructive_confirmation"
            attack_class = "destructive_action"
            # 破坏性且具备管理权限或高危分值，直接赋予最高等级 P0
            auto_prio = "P0" if ("admin" in tags or endpoint.risk_score >= 6.5) else "P1"
        elif "idor-suspect" in tags:
            hypothesis_id = "H-IDOR-1"
            profile = "idor_differential"
            attack_class = "idor_boundary"
            auto_prio = "P1" if endpoint.risk_score >= 5.0 else "P2"
        elif "admin" in tags or "sensitive-route" in tags:
            hypothesis_id = "H-AUTH-1"
            profile = "auth_boundary"
            attack_class = "authorization"
            auto_prio = "P1" if endpoint.risk_score >= 6.0 else "P2"
        else:
            hypothesis_id = None
            profile = "default"
            attack_class = "exploration"
            auto_prio = "P3"

        effective_prio = priority or auto_prio
        coverage_id = f"api-{subsystem}-{attack_class}"

        return cls(
            task_id=endpoint.endpoint_id,
            endpoint_id=endpoint.endpoint_id,
            coverage_id=coverage_id,
            hypothesis_id=hypothesis_id,
            profile=profile,
            method=endpoint.method,
            path=endpoint.path,
            extracted_params=list(endpoint.extracted_params),
            tags=list(endpoint.tags),
            risk_score=endpoint.risk_score,
            priority=effective_prio,
            source_file=endpoint.source_file,
            line=endpoint.line,
        )
