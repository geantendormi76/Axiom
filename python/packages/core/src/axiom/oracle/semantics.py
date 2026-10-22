# -*- coding: utf-8 -*-
"""
参数语义 → 检测族顺序 / 参数优先级（Phase 2 工作项 1）

瓶颈（先于代码存在）：
    检测族的执行顺序此前固定为 `DEFAULT_FAMILY_ORDER`（SQLI→XSS→SSTI→…），与参数
    语义无关。直接后果：参数 `file` 的 LFI 排在最后，预算先被 SQLI/XSS 吃掉；参数
    `option`/`view` 与 `q`/`id` 同序，在总预算封顶时先占额度，把高信号参数挤到后面。
    族内配额（Phase 2 第四轮）只解决"族之间公平"，不解决"先测哪个"。

本模块只做两件事，都不产生请求：
    1. `preferred_families(param)`：给出该参数下**已有族**的优先顺序；
    2. `param_priority(param)`：给出参数之间的排序权重。

硬边界（路线图 §8 工作项 1）：
    - 参数名是**弱信号**，只用于重排，不新增族、不新增请求类型、不放宽授权；
    - `IDOR` 需要双身份对照、`SSRF`/OOB 需要 `CAP_OOB`（Phase 3），因此语义层
      **不提升 SSRF**，也不因参数名自动触发任何未授权动作；
    - 无匹配时返回默认顺序，调用方行为与引入本模块前完全一致。
"""

from __future__ import annotations

import re
from typing import FrozenSet, Iterable, Sequence, Tuple

_CAMEL_BOUNDARY = re.compile(r"(?<=[a-z0-9])(?=[A-Z])")
_TOKEN_SPLIT = re.compile(r"[^0-9a-zA-Z]+")


def split_tokens(name: str) -> Tuple[str, ...]:
    """把参数名拆成小写 token：`content_id` / `contentId` / `Content-ID` → content,id。"""
    if not name:
        return ()
    spaced = _CAMEL_BOUNDARY.sub("_", str(name))
    tokens = [t for t in _TOKEN_SPLIT.split(spaced.lower()) if t]
    return tuple(dict.fromkeys(tokens))


# 规则按"越具体越靠前"排列，首个命中生效。
_SEMANTIC_RULES: Tuple[
    Tuple[str, FrozenSet[str], Tuple[str, ...]], ...
] = (
    (
        "template",
        frozenset({"template", "tpl", "render", "mustache", "handlebars", "jinja"}),
        ("ssti",),
    ),
    (
        "file",
        frozenset(
            {
                "file",
                "filename",
                "filepath",
                "path",
                "dir",
                "directory",
                "folder",
                "include",
                "download",
                "doc",
                "document",
                "attachment",
            }
        ),
        ("lfi",),
    ),
    (
        "search",
        frozenset(
            {
                "q",
                "query",
                "search",
                "s",
                "keyword",
                "keywords",
                "term",
                "terms",
                "filter",
                "text",
                "comment",
                "message",
            }
        ),
        ("xss", "sqli"),
    ),
    (
        "identifier",
        frozenset({"id", "ids", "uid", "uuid", "guid", "pk", "key"}),
        ("sqli", "lfi"),
    ),
)

# 已知低信号参数：不改变族顺序，只在参数之间排到最后。
_LOW_PRIORITY_PARAMS: FrozenSet[str] = frozenset({"option", "view"})

PRIORITY_HIGH = 0
PRIORITY_DEFAULT = 1
PRIORITY_LOW = 2


def semantic_bucket(param: str) -> str:
    """返回参数所属语义桶名；无匹配返回空串。"""
    name = str(param or "").strip()
    if not name:
        return ""
    tokens = set(split_tokens(name))
    lower = name.lower()
    for bucket, token_set, _families in _SEMANTIC_RULES:
        if bucket == "identifier":
            if token_set.intersection(tokens) or lower.endswith("id"):
                return bucket
        elif token_set.intersection(tokens):
            return bucket
    return ""


def preferred_families(param: str) -> Tuple[str, ...]:
    """该参数下应优先执行的**已接线族**（字符串值，与 DetectorFamily.value 一致）。"""
    bucket = semantic_bucket(param)
    for name, _tokens, families in _SEMANTIC_RULES:
        if name == bucket:
            return tuple(families)
    return ()


def param_priority(param: str) -> int:
    """参数之间的执行优先级：0 高信号，1 默认，2 低信号（option/view）。"""
    tokens = set(split_tokens(param))
    name = str(param or "").strip().lower()
    bucket = semantic_bucket(param)
    low = name in _LOW_PRIORITY_PARAMS or bool(tokens & _LOW_PRIORITY_PARAMS)
    if bucket:
        # 低信号优先于语义桶（`option_id` 仍是开关，不当高信号参数处理）。
        if low:
            return PRIORITY_DEFAULT if bucket == "identifier" else PRIORITY_LOW
        return PRIORITY_HIGH
    return PRIORITY_LOW if low else PRIORITY_DEFAULT


def order_families(
    families: Iterable[str], param: str
) -> Tuple[Tuple[str, ...], str]:
    """
    按参数语义重排族序列。

    返回 `(有序族, 依据)`，`依据` 为 `semantic:<bucket>` 或 `default`。
    不增删族：结果集与输入完全一致，只改变顺序；无匹配时原样返回。
    输入顺序即默认顺序（调用方传 `DEFAULT_FAMILY_ORDER` 的子序列）。
    """
    seq = tuple(str(f) for f in families)
    preferred = preferred_families(param)
    if not preferred:
        return seq, "default"
    present = set(seq)
    head = tuple(f for f in preferred if f in present)
    if not head:
        return seq, "default"
    rest = tuple(f for f in seq if f not in set(head))
    return head + rest, f"semantic:{semantic_bucket(param)}"
