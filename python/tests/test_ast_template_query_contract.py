# -*- coding: utf-8 -*-
"""D12: template-literal base prefix + query-key extraction contract."""

from pathlib import Path

from axiom.ast.extractor import JSEndpointExtractor
from axiom.recon.tasks import tasks_from_js_files


def test_template_base_prefix_and_query_key() -> None:
    """`${host}/path?q=${term}` -> /path?q={term}; q is the testable param."""
    code = "http.get(`${this.hostServer}/rest/products/search?q=${t}`);"
    endpoints = JSEndpointExtractor().parse_code(code, "fixture.js")

    assert len(endpoints) == 1
    ep = endpoints[0]
    assert ep.method == "GET"
    assert ep.path == "/rest/products/search?q={t}"

    path = Path("/tmp/axiom-d12-query.js")
    path.write_text(code, encoding="utf-8")
    tasks = tasks_from_js_files([path])

    assert len(tasks) == 1
    assert tasks[0]["method"] == "GET"
    assert tasks[0]["path"] == "/rest/products/search?q=test"
    assert tasks[0]["path_template"] == "/rest/products/search"
    assert tasks[0]["extracted_params"] == ["q"]
    assert tasks[0]["sample_values"]["q"] == ["test"]
    assert tasks[0]["route_id"].startswith("route-")
    assert tasks[0]["parameter_ids"]
    assert "t" not in tasks[0]["extracted_params"]
    assert "this.hostServer" not in tasks[0]["extracted_params"]


def test_absolute_template_path_keeps_path_param() -> None:
    """Existing template path params must not be stripped as a base prefix."""
    code = "axios.get(`/api/users/${userId}/profile`);"
    endpoints = JSEndpointExtractor().parse_code(code, "fixture.js")

    assert len(endpoints) == 1
    ep = endpoints[0]
    assert ep.path == "/api/users/{userId}/profile"
    assert "userId" in ep.extracted_params


def test_post_template_keeps_body_and_query_params() -> None:
    code = "http.post(`${host}/api/orders?source=${src}`, {item_id: 1});"
    endpoints = JSEndpointExtractor().parse_code(code, "fixture.js")
    assert len(endpoints) == 1
    assert endpoints[0].method == "POST"

    path = Path("/tmp/axiom-d12-post.js")
    path.write_text(code, encoding="utf-8")
    tasks = tasks_from_js_files([path])
    assert len(tasks) == 1
    assert tasks[0]["method"] == "POST"
    assert tasks[0]["extracted_params"] == ["item_id", "source"]
    assert "src" not in tasks[0]["extracted_params"]


def test_unresolvable_expression_does_not_become_root() -> None:
    code = """
    fetch(someDynamicUrl);
    unknownCall(anotherValue);
    """
    endpoints = JSEndpointExtractor().parse_code(code, "fixture.js")
    assert endpoints == []
