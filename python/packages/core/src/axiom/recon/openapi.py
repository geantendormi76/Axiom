# -*- coding: utf-8 -*-
"""Minimal OpenAPI 3 / Swagger 2 surface parser (offline spec only)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict, List
from urllib.parse import urlsplit

try:  # PyYAML is a declared project dependency
    import yaml
except Exception:  # pragma: no cover
    yaml = None

_METHODS = ("get", "post", "put", "patch", "delete", "head", "options")


def load_openapi(path: Path | str) -> Dict[str, Any]:
    file_path = Path(path)
    text = file_path.read_text(encoding="utf-8", errors="ignore")
    if file_path.suffix.lower() in {".yaml", ".yml"}:
        if yaml is None:
            raise ValueError("PyYAML is required for YAML OpenAPI specs") from None
        data = yaml.safe_load(text)
    else:
        data = json.loads(text)
    if not isinstance(data, dict):
        raise ValueError("OpenAPI document must be a mapping")
    return data


OPENAPI_DISCOVERY_PATHS = (
    "/openapi.json",
    "/swagger.json",
    "/v3/api-docs",
    "/api-docs",
    "/swagger/v1/swagger.json",
)


def parse_openapi_text(text: str) -> Dict[str, Any]:
    try:
        data = json.loads(text)
    except Exception:
        if yaml is None:
            raise ValueError("PyYAML is required for YAML OpenAPI specs") from None
        data = yaml.safe_load(text)
    if not isinstance(data, dict):
        raise ValueError("OpenAPI document must be a mapping")
    return data


def discover_openapi(transport: Any, base_url: str, timeout: int = 5) -> Any:
    """GET common spec paths through the canonical transport; return (spec, url)."""
    for path in OPENAPI_DISCOVERY_PATHS:
        url = f"{base_url.rstrip('/')}{path}"
        try:
            response = transport.get(url, timeout=timeout)
        except Exception:
            continue
        if not (200 <= int(getattr(response, "status_code", 0) or 0) < 300):
            continue
        text = getattr(response, "text", "") or ""
        if not text.strip():
            continue
        try:
            spec = parse_openapi_text(text)
        except Exception:
            continue
        if isinstance(spec, dict) and isinstance(spec.get("paths"), dict):
            return spec, url
    return None


def _resolve_ref(spec: Dict[str, Any], node: Any) -> Any:
    if not isinstance(node, dict):
        return node
    ref = node.get("$ref")
    if not isinstance(ref, str) or not ref.startswith("#/"):
        return node
    current: Any = spec
    for part in ref[2:].split("/"):
        if not isinstance(current, dict) or part not in current:
            return node
        current = current[part]
    return current


def _schema_properties(spec: Dict[str, Any], schema: Any) -> List[str]:
    schema = _resolve_ref(spec, schema)
    if not isinstance(schema, dict):
        return []
    props = schema.get("properties")
    if isinstance(props, dict):
        return [str(k) for k in props.keys()]
    return []


def _body_fields(spec: Dict[str, Any], operation: Dict[str, Any]) -> tuple[List[str], str]:
    request_body = _resolve_ref(spec, operation.get("requestBody"))
    if isinstance(request_body, dict):
        content = request_body.get("content")
        if isinstance(content, dict):
            for ctype in (
                "application/json",
                "application/x-www-form-urlencoded",
                "multipart/form-data",
            ):
                media = content.get(ctype)
                if isinstance(media, dict):
                    fields = _schema_properties(spec, media.get("schema"))
                    if fields:
                        loc = "form" if "form" in ctype or "multipart" in ctype else "body"
                        return fields, loc
    return [], "body"


def openapi_operations(spec: Dict[str, Any]) -> List[Dict[str, Any]]:
    """Flatten paths/methods into route + parameter descriptors."""
    base_path = ""
    servers = spec.get("servers")
    if isinstance(servers, list) and servers and isinstance(servers[0], dict):
        server_url = str(servers[0].get("url") or "")
        base_path = urlsplit(server_url).path.rstrip("/")
    if not base_path:
        base_path = str(spec.get("basePath") or "").rstrip("/")

    operations: List[Dict[str, Any]] = []
    paths = spec.get("paths")
    if not isinstance(paths, dict):
        return operations
    for raw_path, path_item in paths.items():
        path_item = _resolve_ref(spec, path_item)
        if not isinstance(path_item, dict):
            continue
        path_params = path_item.get("parameters") or []
        for method in _METHODS:
            operation = path_item.get(method)
            if not isinstance(operation, dict):
                continue
            params: Dict[str, str] = {}
            headers: List[str] = []
            cookies: List[str] = []
            for parameter in [*path_params, *(operation.get("parameters") or [])]:
                parameter = _resolve_ref(spec, parameter)
                if not isinstance(parameter, dict):
                    continue
                name = str(parameter.get("name") or "")
                location = str(parameter.get("in") or "query")
                if not name:
                    continue
                if location == "header":
                    headers.append(name)
                elif location == "cookie":
                    cookies.append(name)
                elif location in {"path", "query"}:
                    params[name] = location
                elif location == "body":
                    fields = _schema_properties(spec, parameter.get("schema"))
                    for field in fields:
                        params[field] = "body"
                elif location == "formData":
                    params[name] = "form"

            body_fields, body_location = _body_fields(spec, operation)
            for field in body_fields:
                params[field] = body_location

            path = f"{base_path}{raw_path}" or "/"
            operations.append(
                {
                    "method": method.upper(),
                    "path": path,
                    "params": list(params.keys()),
                    "param_locations": params,
                    "header_params": headers,
                    "cookie_params": cookies,
                    "operation_id": operation.get("operationId") or "",
                }
            )
    return operations
