# -*- coding: utf-8 -*-
"""Phase 1 body/form/header + mining + AST path validity contracts."""

from pathlib import Path

from axiom.recon.forms import extract_forms
from axiom.recon.mining import load_param_wordlist, mine_task_parameters
from axiom.recon.tasks import tasks_from_forms, tasks_from_js_files, tasks_from_urls


def test_js_post_body_and_header_locations() -> None:
    code = (
        "fetch('/api/orders', {method:'POST', "
        "headers:{'X-Tenant':'acme'}, "
        "body: JSON.stringify({item_id:1, qty:2})});"
    )
    path = Path("/tmp/axiom-phase1-body-header.js")
    path.write_text(code, encoding="utf-8")
    tasks = tasks_from_js_files([path], target_host="h.example")

    assert len(tasks) == 1
    task = tasks[0]
    assert task["method"] == "POST"
    assert task["path"] == "/api/orders"
    assert task["extracted_params"] == ["item_id", "qty"]
    assert task["header_params"] == ["X-Tenant"]
    params = {p["name"]: p for p in task["parameters"]}
    assert params["item_id"]["location"] == "body"
    assert params["qty"]["location"] == "body"
    assert params["X-Tenant"]["location"] == "header"
    assert "item_id" in task["parameter_ids"][0] or task["parameter_ids"]


def test_html_form_post_and_get_fields() -> None:
    html = """
    <form action="/login" method="post">
      <input name="username"><input name="password" type="password">
      <input type="submit" name="go">
    </form>
    <form action="/search" method="get">
      <input name="q"><input name="page" type="number">
    </form>
    """
    forms = extract_forms(html, "https://h.example/")
    assert len(forms) == 2

    tasks = tasks_from_forms(forms, "h.example")
    by_path = {t["path"]: t for t in tasks}
    assert by_path["/login"]["method"] == "POST"
    login_params = {p["name"]: p for p in by_path["/login"]["parameters"]}
    assert login_params["username"]["location"] == "form"
    assert login_params["password"]["location"] == "form"
    assert "go" not in login_params

    assert by_path["/search"]["method"] == "GET"
    search_params = {p["name"]: p for p in by_path["/search"]["parameters"]}
    assert search_params["q"]["location"] == "query"
    assert search_params["page"]["location"] == "query"


def test_ast_noise_paths_are_filtered() -> None:
    code = """
    axios.get('/( ');
    axios.get('//');
    axios.get(`/x/${foo()}/y`);
    axios.get(`/rest/products/search?q=${term}`);
    """
    path = Path("/tmp/axiom-phase1-noise.js")
    path.write_text(code, encoding="utf-8")
    tasks = tasks_from_js_files([path], target_host="h.example")

    paths = {t["path"] for t in tasks}
    assert paths == {"/rest/products/search?q=test"}
    assert not any("(" in p or "//" in p or "${" in p for p in paths)


def test_wordlist_mining_is_bounded_and_keeps_route_identity() -> None:
    task = tasks_from_urls(["https://h.example/api/profile"], "h.example")[0]
    route_id = task["route_id"]
    wordlist = load_param_wordlist(limit=500)

    added = mine_task_parameters(task, wordlist, limit=3)
    assert len(added) == 3
    assert task["route_id"] == route_id
    assert all(name in task["extracted_params"] for name in added)
    assert all(name in task["sample_values"] for name in added)
    params = {p["name"]: p for p in task["parameters"]}
    for name in added:
        assert params[name]["source"] == "wordlist"
        assert params[name]["confidence"] == 0.3
        assert params[name]["location"] == "query"
        assert params[name]["parameter_id"]
