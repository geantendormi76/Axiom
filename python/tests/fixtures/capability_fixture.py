# -*- coding: utf-8 -*-
"""
测试夹具：物理出口的**显式**能力溯源与本地授权范围。

背景（DEC-3 / ADR 0005）：
    `CurlToolAdapter` 在物理 subprocess 之前强制要求
      1) 显式 `ResearchScope`（缺省 None -> AuthorizationPrerequisiteError）；
      2) 显式 `skill_context`（缺省 None -> ToolCapabilityViolationError）。
    早期契约测试在引入这两道门禁之前编写，未提供上述两项前置条件。
    本夹具只提供**真实**溯源（canonical 技能注册表声明 + 本地回环范围），
    不放宽、不跳过任何门禁，也不伪造授权记录。
"""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Any, List, Optional

_PY_ROOT = Path(__file__).resolve().parents[2]
_SRC = _PY_ROOT / "packages" / "core" / "src"
if str(_SRC) not in sys.path:
    sys.path.insert(0, str(_SRC))

from axiom.brain.scope import ResearchScope  # noqa: E402
from axiom.tools.capability import canonical_capability_context  # noqa: E402


def capability_context(tool_name: str = "curl") -> Optional[Any]:
    """
    返回仓库内 canonical 技能声明的能力上下文。

    来源：`.agents/skills/*/SKILL.md` 的 `allowed-tools`；无声明则返回 None，
    此时物理出口会继续 Fail-Closed（本夹具不提供任何默认豁免）。
    """
    return canonical_capability_context(tool_name)


def local_scope(
    domain: str = "127.0.0.1",
    allowed_methods: Optional[List[str]] = None,
) -> ResearchScope:
    """
    构造本地回环授权范围（RoE 对回环不做授权记录要求）。

    `allow_destructive=True` 仅用于让夹具能覆盖 POST/PUT/PATCH/DELETE 的物理
    契约测试；回环地址，不涉及任何外部目标。
    """
    return ResearchScope(
        target_domain=domain,
        allowed_methods=allowed_methods or ["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"],
        allow_destructive=True,
    )
