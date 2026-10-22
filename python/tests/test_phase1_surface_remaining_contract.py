# -*- coding: utf-8 -*-
"""Phase 1 remaining: OpenAPI/GraphQL surfaces + modeled/eligible/executed counts."""

from axiom.recon.graphql import graphql_fields
from axiom.recon.openapi import openapi_operations
from axiom.recon.tasks import merge_tasks, tasks_from_graphql, tasks_from_openapi
from axiom.reporting.models import (
    CoverageCheck,
    CoverageLedger,
    CoverageStatus,
    CoverageUnit,
)


def test_openapi_parameters_have_explicit_locations() -> None:
    spec = {
        "openapi": "3.0.0",
        "servers": [{"url": "https://h.example"}],
        "paths": {
            "/users/{id}": {
                "get": {
                    "parameters": [
                        {"in": "path", "name": "id"},
                        {"in": "query", "name": "verbose"},
                        {"in": "header", "name": "X-Tenant"},
                        {"in": "cookie", "name": "sid"},
                    ],
                    "responses": {},
                }
            },
            "/orders": {
                "post": {
                    "requestBody": {
                        "content": {
                            "application/json": {
                                "schema": {
                                    "type": "object",
                                    "properties": {"item_id": {}, "qty": {}},
                                }
                            }
                        }
                    },
                    "responses": {},
                }
            },
        },
    }
    tasks = tasks_from_openapi(openapi_operations(spec), "h.example")
    by_path = {t["path"]: t for t in tasks}

    get_task = by_path["/users/1"]
    get_params = {p["name"]: p for p in get_task["parameters"]}
    assert get_params["id"]["location"] == "path"
    assert get_params["verbose"]["location"] == "query"
    assert get_params["X-Tenant"]["location"] == "header"
    assert get_params["sid"]["location"] == "cookie"
    assert get_task["header_params"] == ["X-Tenant"]
    assert get_task["cookie_params"] == ["sid"]
    assert get_task["extracted_params"] == ["id", "verbose"]

    post_task = by_path["/orders"]
    post_params = {p["name"]: p for p in post_task["parameters"]}
    assert post_params["item_id"]["location"] == "body"
    assert post_params["qty"]["location"] == "body"
    assert post_task["extracted_params"] == ["item_id", "qty"]


def test_graphql_sdl_model_is_explicitly_not_executed() -> None:
    sdl = """
    type Query { user(id: ID!): User orders: [Order] }
    type Mutation { login(email: String!): Token }
    """
    fields = graphql_fields(sdl)
    assert "user" in fields
    assert "orders" in fields
    assert "login" in fields

    tasks = tasks_from_graphql(fields, "h.example")
    assert len(tasks) == 1
    task = tasks[0]
    assert task["method"] == "POST"
    assert task["path"] == "/graphql"
    assert task["extracted_params"] == ["query", "variables", "operationName"]
    assert {p["location"] for p in task["parameters"]} == {"body"}
    assert task["graphql_fields"] == fields
    merged = merge_tasks(tasks)
    assert merged[0]["graphql_fields"] == fields


def test_coverage_counts_are_derived_from_unit_facts() -> None:
    ledger = CoverageLedger(run_id="RUN-COUNTS")
    ledger.add_unit(
        CoverageUnit(
            coverage_id="u1",
            status=CoverageStatus.COVERED,
            eligible=True,
            modeled_parameters=3,
            eligible_parameters=2,
            executed_parameters=2,
            checks=[CoverageCheck("c1", "http", "no_signal", "execution:R:u1")],
        )
    )
    ledger.add_unit(
        CoverageUnit(
            coverage_id="u2",
            status=CoverageStatus.BLOCKED,
            eligible=False,
            modeled_parameters=2,
            eligible_parameters=0,
            executed_parameters=0,
        )
    )
    ledger.add_unit(
        CoverageUnit(
            coverage_id="u3",
            status=CoverageStatus.CANDIDATE,
            eligible=True,
            modeled_parameters=1,
            eligible_parameters=1,
            executed_parameters=1,
            checks=[CoverageCheck("c3", "http", "signal_candidate", "execution:R:u3")],
        )
    )

    metrics = ledger.compute_metrics()
    assert metrics["modeled_surface_count"] == 3
    assert metrics["eligible_surface_count"] == 2
    assert metrics["executed_surface_count"] == 2
    assert metrics["blocked_surface_count"] == 1
    assert metrics["modeled_parameter_count"] == 6
    assert metrics["eligible_parameter_count"] == 3
    assert metrics["executed_parameter_count"] == 3
    assert metrics["blocked_parameter_count"] == 3
    assert metrics["covered_units"] == 1
    assert metrics["candidate_units"] == 1
    assert metrics["coverage_claim"] == "partial"
