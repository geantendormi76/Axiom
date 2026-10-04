# -*- coding: utf-8 -*-
"""
Axiom Katana 资产归一化解构器契约测试
严格断言：
1. 作用域白名单与点号边界防护 (防止伪造域穿透)；
2. URL 端口剥离、fragment 清洗与 query 完整保留；
3. JavaScript 资产（.js, .mjs, .cjs 及 MIME 类型）正交分离；
4. 容错性（忽略畸形 JSON 与空行）与幂等去重。
"""

import json
from pathlib import Path
import pytest
from axiom.recon.katana import KatanaNormalizer, is_target_host


def test_is_target_host_boundary_rule() -> None:
    """【契约 1】严格的主机作用域点号边界规则"""
    target = "ikuai8.com"
    # 合法
    assert is_target_host("ikuai8.com", target) is True
    assert is_target_host("sub.ikuai8.com", target) is True
    assert is_target_host("a.b.c.ikuai8.com", target) is True
    assert is_target_host("SUB.IKUAI8.COM", target) is True
    assert is_target_host("sub.ikuai8.com.", target) is True  # 允许尾部点

    # 非法 (严防域名钓鱼/前缀匹配漏洞)
    assert is_target_host("fakeikuai8.com", target) is False
    assert is_target_host("evil-ikuai8.com", target) is False
    assert is_target_host("ikuai8.com.cn", target) is False
    assert is_target_host("google.com", target) is False
    assert is_target_host("", target) is False
    assert is_target_host(None, target) is False


def test_katana_url_canonicalization() -> None:
    """【契约 2】URL 规范化：剥离默认端口、丢弃 fragment、保留 query"""
    # HTTP 80 剥离
    u1 = KatanaNormalizer.canonicalize_url("http://cloud.ikuai8.com:80/api/v1/login#hash_fragment")
    assert u1 is not None
    assert u1[0] == "http://cloud.ikuai8.com/api/v1/login"
    assert u1[1] == "cloud.ikuai8.com"
    assert u1[2] == "/api/v1/login"

    # HTTPS 443 剥离且完整保留 query
    u2 = KatanaNormalizer.canonicalize_url("https://api.ikuai8.com:443/app.js?v=20261004&debug=true#line10")
    assert u2 is not None
    assert u2[0] == "https://api.ikuai8.com/app.js?v=20261004&debug=true"
    assert u2[1] == "api.ikuai8.com"
    assert u2[2] == "/app.js"

    # 非标准端口保留
    u3 = KatanaNormalizer.canonicalize_url("https://api.ikuai8.com:8443/status")
    assert u3 is not None
    assert u3[0] == "https://api.ikuai8.com:8443/status"


def test_normalize_stream_classification_and_deduplication() -> None:
    """【契约 3】流式解构：JS 正交分流、越界拦截、去重与容错"""
    synthetic_records = [
        # 1. 合法业务 API (带重复出现)
        json.dumps({"endpoint": "https://api.ikuai8.com/api/v1/users", "status_code": 200}),
        json.dumps({"endpoint": "https://api.ikuai8.com/api/v1/users"}),  # 重复项，需被去重
        # 2. 合法前端 JS 资产
        json.dumps({"endpoint": "https://cdn.ikuai8.com/static/bundle.js?hash=abc12345"}),
        json.dumps({"endpoint": "https://cdn.ikuai8.com/static/runtime.mjs"}),
        # 3. 基于 MIME 识别的动态 JS (无 .js 后缀)
        json.dumps({"endpoint": "https://cloud.ikuai8.com/assets/load_script", "content_type": "application/javascript"}),
        # 4. 越界第三方外链 (必须被一票否决)
        json.dumps({"endpoint": "https://cdn.bootcdn.net/ajax/libs/vue.js"}),
        json.dumps({"endpoint": "https://evil-ikuai8.com/phishing"}),
        # 5. 空行与畸形数据
        "",
        "NOT_A_VALID_JSON_STRING",
    ]

    result = KatanaNormalizer.normalize_stream(synthetic_records, target="ikuai8.com")

    assert result.target == "ikuai8.com"
    assert result.total_raw_records == 8  # 剔除空行后有 8 条

    # 业务 URLs 去重后应有 4 个 (users, bundle.js, runtime.mjs, load_script)
    assert len(result.urls) == 4
    url_strings = [r.url for r in result.urls]
    assert "https://api.ikuai8.com/api/v1/users" in url_strings

    # JS 资产应提取出 3 个
    assert len(result.javascript_assets) == 3
    js_urls = [r.url for r in result.javascript_assets]
    assert "https://cdn.ikuai8.com/static/bundle.js?hash=abc12345" in js_urls
    assert "https://cdn.ikuai8.com/static/runtime.mjs" in js_urls
    assert "https://cloud.ikuai8.com/assets/load_script" in js_urls
    assert "https://api.ikuai8.com/api/v1/users" not in js_urls


def test_cli_integration_roundtrip(tmp_path: Path) -> None:
    """【契约 4】CLI 物理文件往返解构测试"""
    input_file = tmp_path / "katana_sample.jsonl"
    urls_out = tmp_path / "out_urls.jsonl"
    js_out = tmp_path / "out_js.jsonl"

    lines = [
        {"endpoint": "https://admin.ikuai8.com/dashboard"},
        {"endpoint": "https://admin.ikuai8.com/main.js"},
    ]
    input_file.write_text("\n".join(json.dumps(x) for x in lines) + "\n", encoding="utf-8")

    res = KatanaNormalizer.normalize_file(input_file, target="ikuai8.com")
    assert len(res.urls) == 2
    assert len(res.javascript_assets) == 1
