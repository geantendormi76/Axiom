# -*- coding: utf-8 -*-
"""
Axiom 前端压缩代码调用上下文与参数恢复引擎 (Business Call Context Resolver)
解决生产前端构建产物（minified / source_line=1）中变量混淆与参数盲区：
- 依靠 AST 节点的物理 start_byte 偏移进行先后判定；
- 向上回溯函数节点锁定词法作用域；
- Last-Writer-Wins 策略识别调用点前最后一次对象声明与重新赋值。
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, List, Optional, Tuple

_IDENT_TYPES = ("identifier", "property_identifier", "string")


@dataclass
class ObjectField:
    """提取出的上下文局部字段快照"""
    name: str
    value: Optional[str] = None
    value_byte: Optional[int] = None
    value_kind: str = "expression"


@dataclass
class BusinessCallContext:
    """业务调用点上下文模型"""
    business_name: Optional[str] = None
    params: List[ObjectField] = field(default_factory=list)
    status: str = "resolved"  # "resolved" | "unresolved"
    call_offset: Optional[int] = None
    raw_identifier: Optional[str] = None


def _nearest_function_node(call_node: Any) -> Any:
    """查找调用点最近的闭包函数祖先节点（本地变量可见作用域）"""
    cur = call_node.parent
    while cur:
        if cur.type in (
            "function_expression",
            "function_declaration",
            "arrow_function",
            "method_definition",
        ):
            return cur
        cur = cur.parent
    return None


def _business_name(call_node: Any) -> Optional[str]:
    """
    向上回溯最近的键值对 (pair)，提取封装该调用点的业务方法名。
    例如在 minified 代码 methods: { giveRouter: function() {...} } 中提取 giveRouter。
    """
    cur = call_node.parent
    while cur:
        if cur.type in ("pair", "object_property"):
            key = cur.child_by_field_name("key")
            if not key and cur.named_children:
                key = cur.named_children[0]
            if key and key.type in _IDENT_TYPES:
                return key.text.decode("utf-8", errors="ignore").strip("'\"`")
        cur = cur.parent
    return None


def _object_pairs(obj_node: Any) -> List[Tuple[str, str, int, str]]:
    """从 AST object 字面量中提取字段三元组: (name, value_text, value_byte, value_kind)"""
    out: List[Tuple[str, str, int, str]] = []
    if not obj_node or obj_node.type != "object":
        return out

    for ch in obj_node.named_children:
        if ch.type in ("pair", "object_property"):
            key = ch.child_by_field_name("key")
            if not key and ch.named_children:
                key = ch.named_children[0]
            val = ch.child_by_field_name("value")
            if not val and len(ch.named_children) > 1:
                val = ch.named_children[1]

            if key and key.type in _IDENT_TYPES:
                name = key.text.decode("utf-8", errors="ignore").strip("'\"`")
                val_text = val.text.decode("utf-8", errors="ignore") if val else ""
                val_byte = val.start_byte if val else ch.start_byte
                kind = "expression"
                if val:
                    if val.type in ("string", "template_string"):
                        kind = "string"
                    elif val.type == "number":
                        kind = "number"
                    elif val.type in ("true", "false"):
                        kind = "boolean"
                    elif val.type == "array":
                        kind = "array"
                    elif val.type == "object":
                        kind = "object"
                out.append((name, val_text, val_byte, kind))
    return out


def _resolve_object_literal(call_node: Any, target_ident: str) -> Optional[Any]:
    """
    在调用点可见函数作用域内，向前线性扫描 var/let/const 声明与赋值，
    返回 start_byte < 调用点 start_byte 且字节偏移最大的 object 字面量节点。
    """
    scope = _nearest_function_node(call_node)
    if not scope:
        return None

    call_offset = call_node.start_byte
    best_candidate: Optional[Tuple[int, Any]] = None

    # 深度优先搜索该作用域内部声明
    stack = [scope]
    while stack:
        cur = stack.pop()

        # 1. 变量声明声明式: var n = {...}
        if cur.type == "variable_declarator":
            ident_node = cur.child_by_field_name("id") or (cur.named_children[0] if cur.named_children else None)
            val_node = cur.child_by_field_name("value")
            if (
                ident_node
                and ident_node.text.decode("utf-8", errors="ignore") == target_ident
                and val_node
                and val_node.type == "object"
                and cur.start_byte < call_offset
            ):
                if best_candidate is None or cur.start_byte > best_candidate[0]:
                    best_candidate = (cur.start_byte, val_node)

        # 2. 重新赋值语句: n = {...}
        elif cur.type == "assignment_expression":
            left = cur.child_by_field_name("left")
            right = cur.child_by_field_name("right")
            if (
                left
                and left.text.decode("utf-8", errors="ignore") == target_ident
                and right
                and right.type == "object"
                and cur.start_byte < call_offset
            ):
                if best_candidate is None or cur.start_byte > best_candidate[0]:
                    best_candidate = (cur.start_byte, right)

        for child in reversed(cur.children):
            stack.append(child)

    return best_candidate[1] if best_candidate else None


class CallContextResolver:
    """调用上下文恢复器"""

    def resolve(self, call_node: Any, target_ident: str) -> BusinessCallContext:
        business = _business_name(call_node)
        obj_node = _resolve_object_literal(call_node, target_ident)
        if not obj_node:
            return BusinessCallContext(
                business_name=business,
                params=[],
                status="unresolved",
                call_offset=call_node.start_byte,
                raw_identifier=target_ident,
            )

        pairs = _object_pairs(obj_node)
        fields = [
            ObjectField(name=k, value=v, value_byte=b, value_kind=kind)
            for k, v, b, kind in pairs
        ]
        return BusinessCallContext(
            business_name=business,
            params=fields,
            status="resolved",
            call_offset=call_node.start_byte,
            raw_identifier=target_ident,
        )
