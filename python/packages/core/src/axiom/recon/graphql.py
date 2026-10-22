# -*- coding: utf-8 -*-
"""Minimal GraphQL schema/introspection parser (offline model only)."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any, List


def load_graphql_schema(path: Path | str) -> Any:
    file_path = Path(path)
    text = file_path.read_text(encoding="utf-8", errors="ignore")
    try:
        return json.loads(text)
    except Exception:
        return text


INTROSPECTION_QUERY = (
    "query AxiomIntrospection { __schema { types { name kind "
    "fields { name } } } }"
)


def fetch_introspection(transport: Any, endpoint: str, timeout: int = 5) -> Any:
    """Execute GraphQL introspection through the canonical transport (POST)."""
    response = transport.post(
        endpoint,
        data={"query": INTROSPECTION_QUERY},
        headers={"Content-Type": "application/json"},
        timeout=timeout,
    )
    status = int(getattr(response, "status_code", 0) or 0)
    if not (200 <= status < 300):
        raise ValueError(f"GraphQL introspection returned HTTP {status}")
    text = getattr(response, "text", "") or ""
    data = json.loads(text)
    if not isinstance(data, dict):
        raise ValueError("GraphQL introspection response is not an object")
    return data


def graphql_fields(document: Any) -> List[str]:
    """Return top-level Query/Mutation field names from introspection JSON or SDL text."""
    fields: List[str] = []
    if isinstance(document, dict):
        schema = document.get("data", document).get("__schema", {})
        types = schema.get("types") if isinstance(schema, dict) else None
        if isinstance(types, list):
            for item in types:
                if not isinstance(item, dict):
                    continue
                if item.get("name") not in {"Query", "Mutation"}:
                    continue
                for field in item.get("fields") or []:
                    if isinstance(field, dict) and field.get("name"):
                        name = str(field["name"])
                        if not name.startswith("__") and name not in fields:
                            fields.append(name)
        return fields

    text = str(document or "")
    for match in re.finditer(r"type\s+(?:Query|Mutation)\s*\{(.*?)\}", text, re.S):
        block = match.group(1)
        for field_match in re.finditer(
            r"(?:^|\s)([A-Za-z_][A-Za-z0-9_]*)\s*(?:\([^)]*\))?\s*:",
            block,
        ):
            name = field_match.group(1)
            if name not in fields:
                fields.append(name)
    return fields
