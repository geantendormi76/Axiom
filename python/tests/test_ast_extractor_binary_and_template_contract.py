# -*- coding: utf-8 -*-
"""
Axiom Tree-sitter AST 二元加号拼接与模板字符串路径提取契约测试
"""

from axiom.ast import JSEndpointExtractor


def test_extractor_parses_binary_expression_concatenation() -> None:
    """【契约 1】解析加号 '+' 拼接的动态 URL，并提取路径参数"""
    js_code = """
    function getUser(userId) {
        return axios.get("/api/v1/users/" + userId + "/profile", {
            params: { tenant_id: 1001 }
        });
    }
    """
    extractor = JSEndpointExtractor()
    endpoints = extractor.parse_code(js_code, "test_binary.js")

    assert len(endpoints) == 1
    ep = endpoints[0]

    assert ep.method == "GET"
    # 路径规范化为占位符形式
    assert ep.path == "/api/v1/users/{userId}/profile"
    assert ep.is_dynamic is True
    # 既包含 query 里的 tenant_id，也提纯出路径变量 userId
    assert "userId" in ep.extracted_params
    assert "tenant_id" in ep.extracted_params


def test_extractor_parses_multi_segment_binary_concatenation() -> None:
    """【契约 2】解析多段加号拼接与非 GET 动词"""
    js_code = """
    function deleteTenant(version, targetId) {
        fetch("/api/" + version + "/tenants/" + targetId + "/delete", {
            method: "DELETE"
        });
    }
    """
    extractor = JSEndpointExtractor()
    endpoints = extractor.parse_code(js_code, "test_multi_binary.js")

    assert len(endpoints) == 1
    ep = endpoints[0]

    assert ep.method == "DELETE"
    assert ep.path == "/api/{version}/tenants/{targetId}/delete"
    assert ep.is_dynamic is True
    assert "version" in ep.extracted_params
    assert "targetId" in ep.extracted_params
