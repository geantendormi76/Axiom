# -*- coding: utf-8 -*-
"""Phase 1 surface identity: route/parameter IDs + sample materialization."""

from pathlib import Path

from axiom.recon.tasks import merge_tasks, tasks_from_js_files, tasks_from_urls


def test_joomla_value_variants_collapse_to_one_route() -> None:
    base = (
        "https://www.ikuai8.com/index.php?option=com_content&view=article"
        "&id=648&content_id={cid}&type_name={kind}&model={model}"
    )
    urls = [
        base.format(cid="1", kind="firewall", model="iKuai-SGW-150"),
        base.format(cid="10", kind="firewall", model="iKuai-SGW-360A"),
        base.format(cid="100", kind="ap", model="IK-AM630"),
    ]
    tasks = tasks_from_urls(urls, "www.ikuai8.com")

    assert len(tasks) == 1
    task = tasks[0]
    assert task["path_template"] == "/index.php"
    assert task["route_key_params"] == {"option": "com_content", "view": "article"}
    assert task["extracted_params"] == [
        "option", "view", "id", "content_id", "type_name", "model"
    ]
    assert task["sample_values"]["content_id"] == ["1", "10", "100"]
    assert task["sample_values"]["type_name"] == ["firewall", "ap"]
    params = {p["name"]: p for p in task["parameters"]}
    assert params["content_id"]["location"] == "query"
    assert params["content_id"]["semantic_class"] == "object_id"
    assert params["option"]["semantic_class"] == "route_control"
    assert len(task["parameter_ids"]) == 6


def test_route_and_parameter_ids_are_stable_across_samples() -> None:
    a = tasks_from_urls(["https://h.example/api/users/123"], "h.example")[0]
    b = tasks_from_urls(["https://h.example/api/users/456"], "h.example")[0]

    assert a["route_id"] == b["route_id"]
    assert a["path_template"] == "/api/users/{id}"
    assert a["parameter_ids"] == b["parameter_ids"]
    assert a["parameters"][0]["location"] == "path"
    assert a["parameters"][0]["semantic_class"] == "object_id"


def test_js_query_key_is_materialized_not_template() -> None:
    path = Path("/tmp/axiom-phase1-surface.js")
    path.write_text(
        "http.get(`${this.hostServer}/rest/products/search?q=${term}`);",
        encoding="utf-8",
    )
    tasks = tasks_from_js_files([path], target_host="127.0.0.1")

    assert len(tasks) == 1
    task = tasks[0]
    assert task["path"] == "/rest/products/search?q=test"
    assert task["path_template"] == "/rest/products/search"
    assert task["extracted_params"] == ["q"]
    assert task["sample_values"]["q"] == ["test"]
    assert task["parameters"][0]["semantic_class"] == "search"
    assert task["route_id"].startswith("route-")
    assert task["parameter_ids"]


def test_merge_by_route_unions_parameters_and_samples() -> None:
    url_tasks = tasks_from_urls(
        ["https://h.example/search?q=hello", "https://h.example/search?q=other"],
        "h.example",
    )
    js_tasks = [
        {
            "method": "GET",
            "path": "/search?q=test&lang=en",
            "extracted_params": ["q", "lang"],
            "source_file": "app.js",
            "line": 3,
        }
    ]
    merged = merge_tasks(url_tasks, js_tasks)

    assert len(merged) == 1
    assert merged[0]["route_id"]
    assert merged[0]["extracted_params"] == ["q", "lang"]
    assert merged[0]["sample_values"]["q"] == ["hello", "other", "test"]
    assert merged[0]["sample_values"]["lang"] == ["en"]
    assert len(merged[0]["parameter_ids"]) == 2
