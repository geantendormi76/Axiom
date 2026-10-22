# -*- coding: utf-8 -*-
"""
Axiom 可信工具能力上下文解析器 (Canonical Capability Provenance Resolver)

职责：
    从仓库内**已声明**的 Agent Skills 剧本 (`.agents/skills/*/SKILL.md`) 中，
    解析出某个物理工具 (curl / ffuf / ...) 的显式 `allowed-tools` 授权来源，
    供物理出口 `CapabilityEnforcementGate` 做能力准入判定。

铁律（与 ADR 0005 / DEC-3 对齐）：
    1. 只读、确定性：同一仓库状态下永远返回同一上下文（按 skill_id 排序取首）；
    2. 不发明、不默认：无任何技能声明该工具时返回 None，由调用方/物理出口
       Fail-Closed 拒绝，绝不生成"默认凭据"或隐式豁免；
    3. 不做网络行为、不读取任何真实凭据，仅解析本地 Markdown Frontmatter。
"""

from __future__ import annotations

from functools import lru_cache
from pathlib import Path
from typing import Any, List, Optional

from axiom.skills.registry import SkillRegistry
from axiom.tools.contracts import CapabilityEnforcementGate


def _find_repo_root(start: Path) -> Path:
    """向上定位同时含 configs/ 与 python/ 的仓库根目录（与 brain/scope.py 同规则）。"""
    for parent in start.parents:
        if (parent / "configs").is_dir() and (parent / "python").is_dir():
            return parent
    return start.parent


_REPO_ROOT = _find_repo_root(Path(__file__).resolve())


def _skill_dirs(repo_root: Path) -> tuple[Path, ...]:
    return (repo_root / ".agents" / "skills", repo_root / "skills")


@lru_cache(maxsize=16)
def canonical_capability_context(
    tool_name: str = "curl",
    repo_root: Optional[str] = None,
) -> Optional[Any]:
    """
    解析某物理工具的**唯一确定性**技能能力上下文。

    参数：
        tool_name: 归一化工具名（如 "curl"），与 `allowed-tools` 条目同构。
        repo_root: 可选仓库根目录覆盖（用于测试隔离；缺省按代码位置推导）。

    返回：
        匹配技能的 `SkillMetadata`（含 name / allowed_tools），或 None。

    Fail-Closed：
        - 目录不存在 → 跳过（不视为授权）；
        - 无任一技能声明该工具 → 返回 None（不伪造授权）；
        - 多个技能匹配 → 按 skill_id 字典序取首（确定性，无随机）。
    """
    root = Path(repo_root) if repo_root else _REPO_ROOT
    registered: List[Any] = []
    for directory in _skill_dirs(root):
        if not directory.is_dir():
            continue
        registered.extend(SkillRegistry.load_from_directory(directory).list_all())

    matching = sorted(
        (
            skill
            for skill in registered
            if CapabilityEnforcementGate.is_tool_allowed(
                tool_name, skill.metadata.allowed_tools
            )
        ),
        key=lambda skill: skill.skill_id,
    )
    if not matching:
        return None
    return matching[0].metadata


def clear_capability_cache() -> None:
    """清空解析缓存（仅测试夹具使用；生产路径不调用）。"""
    canonical_capability_context.cache_clear()
