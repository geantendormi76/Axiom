# -*- coding: utf-8 -*-
"""
Axiom Tree-sitter AST 前端 JavaScript 接口与参数深度提炼引擎
严格符合 WHATWG Fetch API 与 Axios 客户端调用规范：
1. fetch(url, { method: 'POST', body: ... }) 动词重写与载荷提炼；
2. axios.post(url, data) 载荷提炼 vs axios.get(url, { params: ... }) 配置提炼；
3. 支持动态二元加号拼接 (BinaryExpression) 与模板字符串语法树展开；
4. 压缩单行代码词法作用域恢复。
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any, List, Optional, Set, Tuple
import tree_sitter_javascript
from tree_sitter import Language, Parser

from axiom.ast.context import CallContextResolver, _object_pairs
from axiom.ast.models import EndpointIR

HTTP_METHODS: Set[str] = {"GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS"}
STATE_CHANGING_METHODS: Set[str] = {"POST", "PUT", "PATCH"}


class JSEndpointExtractor:
    """
    基于 Tree-sitter C 内核的高保真静态端点解析器
    """

    def __init__(self) -> None:
        self.language = Language(tree_sitter_javascript.language())
        try:
            self.parser = Parser(self.language)
        except (TypeError, ValueError):
            self.parser = Parser()
            self.parser.language = self.language
        self.context_resolver = CallContextResolver()

    def parse_code(self, code: str, file_path: str = "inline.js") -> List[EndpointIR]:
        """从 JavaScript 源码文本中提炼端点清单"""
        if not code.strip():
            return []

        tree = self.parser.parse(bytes(code, "utf-8"))
        endpoints: List[EndpointIR] = []

        # 非递归 DFS 遍历，防御数万行压缩代码调用栈溢出
        stack = [tree.root_node]
        while stack:
            node = stack.pop()
            if node.type == "call_expression":
                ep = self._extract_call(node, file_path)
                if ep:
                    endpoints.append(ep)
            for child in reversed(node.children):
                stack.append(child)

        return endpoints

    def parse_file(self, file_path: Path | str) -> List[EndpointIR]:
        """从本地物理 JavaScript 文件解析"""
        p = Path(file_path)
        if not p.is_file():
            raise FileNotFoundError(f"Source file not found: {p}")
        code = p.read_text(encoding="utf-8", errors="ignore")
        return self.parse_code(code, file_path=str(p))

    def _resolve_path_expression(self, node: Any) -> Tuple[Optional[str], List[str]]:
        """
        从 AST 节点递归解析路径字符串及其内嵌参数
        支持：字符串字面量、二元加号拼接与 ES6 模板字符串
        """
        if node is None:
            return None, []

        node_type = node.type

        # 1. 普通字符串字面量: "/api/v1/users"
        if node_type == "string":
            raw = node.text.decode("utf-8", errors="ignore").strip("'\"")
            return raw, []

        # 2. ES6 模板字符串: `/api/v1/users/${userId}/profile`
        if node_type == "template_string":
            raw = node.text.decode("utf-8", errors="ignore").strip("`")
            params = re.findall(r"\$\{([a-zA-Z0-9_$.]+)\}", raw)
            normalized = re.sub(r"\$\{([a-zA-Z0-9_$.]+)\}", r"{\1}", raw)

            # D12: 去掉 `${this.hostServer}` / `${baseUrl}` 这类基址前缀，
            # 否则 `/rest/...` 会变成 `{this.hostServer}/rest/...` 并被
            # `_extract_call` 的 startswith("/") 丢弃。只处理成员表达式或
            # 已知基址名，避免误伤 `{tenant}/api/...` 这类真实路径参数。
            prefix = re.match(r"^\{([^{}]+)\}(?=/)", normalized)
            if prefix:
                prefix_name = prefix.group(1)
                if "." in prefix_name or prefix_name.lower() in {
                    "host", "hostserver", "baseurl", "base", "origin", "apibase"
                }:
                    normalized = normalized[prefix.end():]
                    params = [p for p in params if p != prefix_name]

            return normalized, params

        # 3. 标识符变量 (路径占位符): userId
        if node_type == "identifier":
            name = node.text.decode("utf-8", errors="ignore").strip()
            return f"{{{name}}}", [name]

        # 4. 成员表达式属性: user.id
        if node_type == "member_expression":
            name = node.text.decode("utf-8", errors="ignore").strip()
            return f"{{{name}}}", [name]

        # 5. 二元加号拼接: "/api/v1/users/" + userId + "/profile"
        if node_type == "binary_expression":
            op_node = node.child_by_field_name("operator")
            op_text = op_node.text.decode("utf-8", errors="ignore").strip() if op_node else ""
            if not op_text:
                for ch in node.children:
                    if ch.type == "+":
                        op_text = "+"
                        break
            if op_text != "+":
                return None, []

            left = node.child_by_field_name("left") or (node.named_children[0] if node.named_children else None)
            right = node.child_by_field_name("right") or (node.named_children[1] if len(node.named_children) > 1 else None)
            if not left or not right:
                return None, []

            left_path, left_params = self._resolve_path_expression(left)
            right_path, right_params = self._resolve_path_expression(right)
            if left_path is None or right_path is None:
                return None, []

            return left_path + right_path, left_params + right_params

        # 6. 括号包装表达式: (('/api/' + id))
        if node_type == "parenthesized_expression":
            if node.named_children:
                return self._resolve_path_expression(node.named_children[0])
            return None, []

        # 7. 函数调用穿透: encodeURIComponent(id)
        if node_type == "call_expression":
            c_args = node.child_by_field_name("arguments")
            if c_args and c_args.named_children:
                return self._resolve_path_expression(c_args.named_children[0])
            return "{param}", []

        return None, []

    def _extract_params_from_node(
        self,
        node: Any,
        call_node: Any,
        call_contexts: List[Any],
    ) -> List[str]:
        """从对象字面量、标识符或 JSON.stringify 调用中提取参数名"""
        params: List[str] = []
        if not node:
            return params

        # 1. 直接对象字面量: { a: 1, b: 2 }
        if node.type == "object":
            pairs = _object_pairs(node)
            params.extend([k for k, _, _, _ in pairs])

        # 2. 标识符引用: 如 n (触发词法作用域恢复算法)
        elif node.type == "identifier":
            ident_name = node.text.decode("utf-8", errors="ignore")
            ctx = self.context_resolver.resolve(call_node, ident_name)
            call_contexts.append(ctx)
            if ctx.status == "resolved":
                params.extend([f.name for f in ctx.params])

        # 3. JSON.stringify(payload) 调用
        elif node.type == "call_expression":
            f_node = node.child_by_field_name("function")
            f_text = f_node.text.decode("utf-8", errors="ignore") if f_node else ""
            if "JSON.stringify" in f_text:
                c_args = node.child_by_field_name("arguments")
                if c_args and c_args.named_children:
                    params.extend(
                        self._extract_params_from_node(
                            c_args.named_children[0], call_node, call_contexts
                        )
                    )

        return params

    def _extract_header_params(
        self, named_args: List[Any], call_node: Any, call_contexts: List[Any]
    ) -> List[str]:
        """Extract top-level `headers: { ... }` keys from request config objects."""
        names: List[str] = []
        for arg in named_args:
            if getattr(arg, "type", "") != "object":
                continue
            for pair in arg.named_children:
                if pair.type not in ("pair", "object_property"):
                    continue
                k = pair.child_by_field_name("key")
                v = pair.child_by_field_name("value")
                if not k or not v:
                    continue
                key_text = k.text.decode("utf-8", errors="ignore").strip("'\"`").lower()
                if key_text == "headers":
                    for name in self._extract_params_from_node(v, call_node, call_contexts):
                        if name.lower() == "cookie":
                            continue
                        if name not in names:
                            names.append(name)
        return names

    def _extract_cookie_params(self, named_args: List[Any]) -> List[str]:
        """Extract cookie names from a literal `headers: { Cookie: 'a=1; b=2' }`."""
        names: List[str] = []
        for arg in named_args:
            if getattr(arg, "type", "") != "object":
                continue
            for pair in arg.named_children:
                if pair.type not in ("pair", "object_property"):
                    continue
                k = pair.child_by_field_name("key")
                v = pair.child_by_field_name("value")
                if not k or not v:
                    continue
                key_text = k.text.decode("utf-8", errors="ignore").strip("'\"`").lower()
                if key_text != "headers" or v.type != "object":
                    continue
                for header_pair in v.named_children:
                    hk = header_pair.child_by_field_name("key")
                    hv = header_pair.child_by_field_name("value")
                    if not hk or not hv:
                        continue
                    if hk.text.decode("utf-8", errors="ignore").strip("'\"`").lower() != "cookie":
                        continue
                    cookie_text = hv.text.decode("utf-8", errors="ignore").strip("'\"`")
                    for segment in cookie_text.split(";"):
                        name = segment.split("=", 1)[0].strip()
                        if name and name not in names:
                            names.append(name)
        return names

    def _extract_call(self, call_node: Any, file_path: str) -> Optional[EndpointIR]:
        """解构单个 call_expression 节点"""
        func_node = call_node.child_by_field_name("function")
        args_node = call_node.child_by_field_name("arguments")
        if not func_node or not args_node:
            return None

        line = call_node.start_point[0] + 1
        call_sig = func_node.text.decode("utf-8", errors="ignore").strip()
        method = "GET"
        path = ""
        params: List[str] = []
        header_params: List[str] = []
        cookie_params: List[str] = []
        call_contexts = []
        named_args = args_node.named_children

        # -------------------------------------------------------------
        # 模式 1: 成员方法调用 (如 axios.get, axios.post, $http.post, api.delete)
        # -------------------------------------------------------------
        if func_node.type == "member_expression":
            prop_node = func_node.child_by_field_name("property")
            prop_name = prop_node.text.decode("utf-8", errors="ignore").upper() if prop_node else ""

            if prop_name in HTTP_METHODS:
                method = prop_name

            # 寻找首个字符串或拼接表达式作为 path
            arg_idx = 0
            for idx, arg in enumerate(named_args):
                p_str, p_params = self._resolve_path_expression(arg)
                if p_str and (p_str.startswith("/") or "api" in p_str.lower()):
                    path = p_str
                    params.extend(p_params)
                    arg_idx = idx
                    break

            # 参数提炼
            if path and len(named_args) > (arg_idx + 1):
                next_arg = named_args[arg_idx + 1]
                # POST/PUT/PATCH 状态修改方法：下一个参数即为 payload 数据
                if method in STATE_CHANGING_METHODS:
                    params.extend(
                        self._extract_params_from_node(next_arg, call_node, call_contexts)
                    )
                # GET/DELETE 只读方法：检查是否为 { params: {...} } 包装
                elif next_arg.type == "object":
                    for pair in next_arg.named_children:
                        if pair.type in ("pair", "object_property"):
                            k = pair.child_by_field_name("key")
                            v = pair.child_by_field_name("value")
                            if k and v:
                                k_text = k.text.decode("utf-8", errors="ignore").strip("'\"`").lower()
                                if k_text in ("params", "data"):
                                    params.extend(
                                        self._extract_params_from_node(v, call_node, call_contexts)
                                    )

        # -------------------------------------------------------------
        # 模式 2: 独立标识符调用 (如 fetch, request)
        # -------------------------------------------------------------
        elif func_node.type == "identifier":
            fname = func_node.text.decode("utf-8", errors="ignore").lower()
            if fname in {"fetch", "request"}:
                # 场景 A: fetch('/api/path', { method: 'POST', body: ... })
                if named_args and named_args[0].type != "object":
                    p_str, p_params = self._resolve_path_expression(named_args[0])
                    if p_str and (p_str.startswith("/") or "api" in p_str.lower()):
                        path = p_str
                        params.extend(p_params)

                    # 第二参数为 RequestInit 配置项
                    if len(named_args) > 1 and named_args[1].type == "object":
                        init_obj = named_args[1]
                        for pair in init_obj.named_children:
                            if pair.type in ("pair", "object_property"):
                                k = pair.child_by_field_name("key")
                                v = pair.child_by_field_name("value")
                                if k and v:
                                    k_text = k.text.decode("utf-8", errors="ignore").strip("'\"`").lower()
                                    if k_text == "method":
                                        method = v.text.decode("utf-8", errors="ignore").strip("'\"`").upper()
                                    elif k_text in ("body", "data", "params"):
                                        params.extend(
                                            self._extract_params_from_node(v, call_node, call_contexts)
                                        )

                # 场景 B: request({ url: '/api/path', method: 'POST', data: ... })
                elif named_args and named_args[0].type == "object":
                    cfg_obj = named_args[0]
                    for pair in cfg_obj.named_children:
                        if pair.type in ("pair", "object_property"):
                            k = pair.child_by_field_name("key")
                            v = pair.child_by_field_name("value")
                            if k and v:
                                k_text = k.text.decode("utf-8", errors="ignore").strip("'\"`").lower()
                                if k_text == "url":
                                    p_str, p_params = self._resolve_path_expression(v)
                                    if p_str:
                                        path = p_str
                                        params.extend(p_params)
                                elif k_text in ("method", "type"):
                                    method = v.text.decode("utf-8", errors="ignore").strip("'\"`").upper()
                                elif k_text in ("data", "body", "params"):
                                    params.extend(
                                        self._extract_params_from_node(v, call_node, call_contexts)
                                    )

        if not path or not path.startswith("/"):
            return None

        header_params = self._extract_header_params(named_args, call_node, call_contexts)
        cookie_params = self._extract_cookie_params(named_args)
        is_dynamic = "{" in path or "}" in path or "$" in path
        return EndpointIR(
            method=method,
            path=path,
            source_file=file_path,
            line=line,
            is_dynamic=is_dynamic,
            extracted_params=sorted(list(set(params))),
            header_params=sorted(list(set(header_params))),
            cookie_params=sorted(list(set(cookie_params))),
            call_signature=call_sig,
            call_contexts=call_contexts,
        )
