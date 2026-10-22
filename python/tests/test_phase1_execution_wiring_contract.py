# -*- coding: utf-8 -*-
"""Phase 1 remaining execution wiring: form encoding, header/cookie skip, auto discovery."""

from axiom.ast.models import EndpointIR
from axiom.brain.scope import ResearchScope
from axiom.oracle.dispatch import BudgetedSession, DetectorDispatcher, DetectorFamily
from axiom.recon.graphql import fetch_introspection, graphql_fields
from axiom.oracle.detectors import cmdi_detector
from axiom.recon.openapi import discover_openapi


class _Resp:
    def __init__(self, text: str = "{}", status_code: int = 200) -> None:
        self.text = text
        self.status_code = status_code
        self.headers = {"content-type": "application/json"}
        self.raw_bytes = text.encode()
        self.latency_ms = 1.0
        self.status = "SUCCESS"
        self.error_message = ""


class _Transport:
    def __init__(self) -> None:
        self.calls = []

    def request(self, method, url, payload=None, headers=None, timeout=None, **kwargs):
        self.calls.append(("request", method, url, payload, headers))
        return _Resp()

    def get(self, url, **kwargs):
        self.calls.append(("get", url))
        return _Resp()

    def post(self, url, data=None, headers=None, **kwargs):
        self.calls.append(("post", url, data, headers))
        return _Resp()


def test_form_session_encodes_urlencoded_not_json() -> None:
    transport = _Transport()
    session = BudgetedSession(transport, 5, form_mode=True)
    session.post("http://h.example/login", data={"username": "a", "password": "b"}, timeout=2)

    assert session.used == 1
    method, _kind, _url, payload, headers = transport.calls[0]
    assert method == "request"
    assert payload == b"username=a&password=b"
    assert headers["Content-Type"] == "application/x-www-form-urlencoded"


def test_header_and_cookie_params_are_explicitly_not_executed() -> None:
    transport = _Transport()
    dispatcher = DetectorDispatcher(
        transport=transport,
        scope=ResearchScope(target_domain="h.example"),
        max_probes=10,
        families=[DetectorFamily.XSS],
    )
    endpoint = EndpointIR(
        method="GET",
        path="/api/x",
        endpoint_id="GET:/api/x",
        extracted_params=["X-Tenant", "sid"],
        param_locations={"X-Tenant": "header", "sid": "cookie"},
    )
    batch = dispatcher.dispatch(endpoint, "http://h.example")

    assert batch.probes_used == 0
    assert transport.calls == []
    reasons = {(s.param, s.reason) for s in batch.skips}
    assert ("X-Tenant", "LOCATION_NOT_EXECUTABLE:header") in reasons
    assert ("sid", "LOCATION_NOT_EXECUTABLE:cookie") in reasons


def test_cmdi_static_linux_text_is_not_a_finding() -> None:
    class _Static:
        def get(self, url, **kwargs):
            return _Resp("Linux server documentation page", 200)

    result = cmdi_detector.check("http://h.example/x?id=1", "id", sess=_Static(), timeout=1)
    assert result["vulnerable"] is False
    assert "matched <os>" not in " ".join(result.get("evidence") or [])


def test_openapi_auto_discovery_uses_canonical_get() -> None:
    spec = '{"openapi":"3.0.0","paths":{"/x":{"get":{"responses":{}}}}}'
    transport = _Transport()
    transport.get = lambda url, **kwargs: _Resp(spec) if url.endswith("/openapi.json") else _Resp("{}", 404)  # type: ignore[assignment]
    found = discover_openapi(transport, "http://h.example")
    assert found is not None
    document, url = found
    assert document["paths"]["/x"]
    assert url.endswith("/openapi.json")


def test_graphql_introspection_execution_and_fields() -> None:
    payload = {
        "data": {
            "__schema": {
                "types": [
                    {
                        "name": "Query",
                        "kind": "OBJECT",
                        "fields": [{"name": "products"}],
                    }
                ]
            }
        }
    }
    transport = _Transport()
    transport.post = lambda url, **kwargs: _Resp(__import__("json").dumps(payload))  # type: ignore[assignment]
    document = fetch_introspection(transport, "http://h.example/graphql")
    assert graphql_fields(document) == ["products"]
