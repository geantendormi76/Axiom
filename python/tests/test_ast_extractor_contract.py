# -*- coding: utf-8 -*-
"""
Axiom Tree-sitter AST 接口与参数契约提取器测试
断言：
1. 标准 HTTP 客户端调用 (axios, fetch, $http) 精确解析；
2. 生产压缩单行 (minified / line=1) 作用域回溯与参数恢复；
3. 对象赋值 Last-Writer-Wins 原则；
4. 作用域隔离与未解析标识符优雅降级；
5. EndpointRegistry 聚合与合并特征。
"""

import pytest
from axiom.ast import EndpointIR, EndpointRegistry, JSEndpointExtractor


def test_extractor_parses_standard_calls() -> None:
    """【契约 1】解析标准库与主流框架的显式调用"""
    js_code = """
    // 1. axios 成员调用
    axios.get('/api/v1/users');
    axios.post('/api/v1/orders', { order_id: 1001, count: 2 });
    api.delete('/api/v1/items/99');

    // 2. fetch 标识符调用
    fetch('/api/v2/auth/login', { method: 'POST' });

    // 3. 注释中的虚假 URL (必须被 C 语言 AST 语法树忽略)
    // fetch('/api/fake/comment_route');
    """

    extractor = JSEndpointExtractor()
    endpoints = extractor.parse_code(js_code, "app.js")

    assert len(endpoints) == 4

    ep_map = {e.endpoint_id: e for e in endpoints}

    # 验证 GET /api/v1/users
    assert "GET:/api/v1/users" in ep_map
    assert ep_map["GET:/api/v1/users"].extracted_params == []

    # 验证 POST /api/v1/orders 及其参数提取
    post_orders = ep_map["POST:/api/v1/orders"]
    assert post_orders.method == "POST"
    assert post_orders.extracted_params == ["count", "order_id"]

    # 验证 DELETE /api/v1/items/99
    assert "DELETE:/api/v1/items/99" in ep_map

    # 验证 POST /api/v2/auth/login
    assert "POST:/api/v2/auth/login" in ep_map


def test_extractor_minified_scope_recovery() -> None:
    """【契约 2】混淆单行代码 (line=1) 作用域回溯与参数恢复"""
    minified_js = (
        "var M={methods:{giveOrder:function(){var n={order_id:999,user_id:101};"
        "$http.post('/api/v1/orders/detail',n);}}};"
    )

    extractor = JSEndpointExtractor()
    endpoints = extractor.parse_code(minified_js, "bundle.min.js")

    assert len(endpoints) == 1
    ep = endpoints[0]

    assert ep.line == 1
    assert ep.method == "POST"
    assert ep.path == "/api/v1/orders/detail"
    assert ep.extracted_params == ["order_id", "user_id"]
    assert len(ep.call_contexts) == 1
    ctx = ep.call_contexts[0]
    assert ctx.status == "resolved"
    assert ctx.business_name == "giveOrder"


def test_reassignment_last_writer_wins() -> None:
    """【契约 3】同作用域内变量多次赋值，取调用点前最后一次"""
    js_code = """
    function updateProfile() {
        var n = { obsolete_key: 1 };
        n = { final_param_a: 'hello', final_param_b: 'world' };
        axios.post('/api/profile/update', n);
        n = { after_call_key: 999 };
    }
    """
    extractor = JSEndpointExtractor()
    endpoints = extractor.parse_code(js_code)
    assert len(endpoints) == 1
    ep = endpoints[0]
    assert ep.extracted_params == ["final_param_a", "final_param_b"]


def test_scope_isolation_inner_does_not_leak() -> None:
    """【契约 4】作用域隔离：外部变量不污染内部独立闭包"""
    js_code = """
    function outer() {
        var n = { outer_key: 1 };
        function inner() {
            var n = { inner_key: 2 };
            axios.post('/api/inner', n);
        }
    }
    """
    extractor = JSEndpointExtractor()
    endpoints = extractor.parse_code(js_code)
    assert len(endpoints) == 1
    ep = endpoints[0]
    assert ep.extracted_params == ["inner_key"]


def test_dynamic_template_path_flagged() -> None:
    """【契约 5】动态模板字符串标记 is_dynamic=True"""
    js_code = "axios.get('/api/users/${userId}/profile');"
    extractor = JSEndpointExtractor()
    endpoints = extractor.parse_code(js_code)
    assert len(endpoints) == 1
    ep = endpoints[0]
    assert ep.is_dynamic is True


def test_endpoint_registry_aggregation() -> None:
    """【契约 6】EndpointRegistry 幂等去重与特征聚合"""
    ep1 = EndpointIR(method="POST", path="/api/login", extracted_params=["username"])
    ep2 = EndpointIR(method="POST", path="/api/login", extracted_params=["password"])

    registry = EndpointRegistry()
    registry.register_all([ep1, ep2])

    assert len(registry) == 1
    merged = registry.get("POST:/api/login")
    assert merged.extracted_params == ["password", "username"]
