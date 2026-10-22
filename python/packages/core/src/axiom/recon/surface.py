# -*- coding: utf-8 -*-
"""Phase 1 surface identity: stable Route/Parameter IDs + sample materialization.

Pure functions only. No network, no persistence, no second source of truth.
"""

from __future__ import annotations

import hashlib
import re
from typing import Dict, List, Optional, Sequence, Tuple
from urllib.parse import parse_qsl, quote_plus, urlsplit, urlunsplit

# Query keys that dispatch to a handler/controller. They are part of route
# identity, but remain testable parameters (route_control) at low priority.
ROUTE_KEY_NAMES: frozenset[str] = frozenset({
    "option", "view", "task", "controller", "action", "module",
})

_ID_NAMES: frozenset[str] = frozenset({
    "id", "uid", "user_id", "userid", "account_id", "order_id", "doc_id",
    "tenant_id", "uuid", "member_id", "gwid", "content_id", "item_id",
})

_SEARCH_NAMES: frozenset[str] = frozenset({"q", "query", "search", "keyword", "kw"})
_REDIRECT_NAMES: frozenset[str] = frozenset({"url", "next", "redirect", "return", "callback", "target"})
_FILE_NAMES: frozenset[str] = frozenset({"file", "path", "filename", "download", "template", "tpl"})

_PLACEHOLDER_RE = re.compile(r"\{([^{}]+)\}")
_UUID_RE = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)
_HEX_ID_RE = re.compile(r"^[0-9a-fA-F]{16,}$")


def _sha_id(prefix: str, *parts: str) -> str:
    raw = "|".join(parts)
    return f"{prefix}-{hashlib.sha256(raw.encode('utf-8')).hexdigest()[:24]}"


def is_valid_ast_path(path: str) -> bool:
    """Reject AST artifacts that are not executable HTTP paths (D9)."""
    if not path or not path.startswith("/"):
        return False
    path_only = path.split("?", 1)[0]
    if path_only == "//" or "//" in path_only:
        return False
    if "(" in path or ")" in path or "${" in path:
        return False
    if any(ch.isspace() for ch in path) or "\\" in path:
        return False
    return True


def normalize_path_template(path: str) -> str:
    """Normalize only object-identifier path segments; keep static segments.

    - `/api/users/123` -> `/api/users/{id}`
    - `/api/users/{userId}` -> unchanged (AST already supplied a name)
    - `/api/v1/users` -> unchanged (version segment is not an object id)
    """
    path_only = (path or "/").split("?", 1)[0]
    out: List[str] = []
    for segment in path_only.split("/"):
        if not segment:
            out.append(segment)
            continue
        if _PLACEHOLDER_RE.fullmatch(segment):
            out.append(segment)
        elif segment.isdigit() or _UUID_RE.match(segment) or _HEX_ID_RE.match(segment):
            out.append("{id}")
        else:
            out.append(segment)
    normalized = "/".join(out)
    return normalized or "/"


def _sample_for(name: str, location: str) -> str:
    lowered = name.lower()
    if location == "path":
        return "1"
    if lowered in _ID_NAMES or lowered.endswith("_id") or lowered in {"page", "limit", "offset", "i"}:
        return "1"
    return "test"


def _materialize_placeholders(text: str, location: str) -> Tuple[str, Dict[str, str]]:
    samples: Dict[str, str] = {}

    def repl(match: re.Match[str]) -> str:
        name = match.group(1).strip()
        # Skip JS expressions already wrapped by AST as `${...}`? They still
        # contain a placeholder; materialize deterministically instead of
        # emitting an invalid URL.
        sample = _sample_for(name, location)
        samples[name] = sample
        return sample

    return _PLACEHOLDER_RE.sub(repl, text), samples


def materialize_path(path: str) -> Tuple[str, Dict[str, List[str]]]:
    """Return an executable path plus per-parameter sample values.

    Query values are materialized (`q={t}` -> `q=test`); concrete values are
    preserved as samples. Path placeholders are materialized (`{userId}` -> 1).
    """
    parsed = urlsplit(path or "/")
    path_only, path_samples = _materialize_placeholders(parsed.path or "/", "path")
    samples: Dict[str, List[str]] = {}
    for name, value in path_samples.items():
        samples.setdefault(name, []).append(value)

    pairs: List[str] = []
    for key, value in parse_qsl(parsed.query, keep_blank_values=True):
        materialized, value_samples = _materialize_placeholders(value, "query")
        if not materialized:
            materialized = _sample_for(key, "query")
        pairs.append(f"{quote_plus(key)}={quote_plus(materialized)}")
        samples.setdefault(key, []).append(materialized)
        for var_name, sample in value_samples.items():
            # A template value variable is not a parameter name; keep only
            # the query key as the parameter identity.
            if var_name == key:
                continue
            samples.setdefault(key, []).append(sample)

    materialized_path = urlunsplit(("", "", path_only, "&".join(pairs), ""))
    return materialized_path or "/", samples


def _semantic_class(name: str, location: str, samples: Sequence[str]) -> str:
    lowered = name.lower()
    if location == "query" and lowered in ROUTE_KEY_NAMES:
        return "route_control"
    if lowered in _SEARCH_NAMES:
        return "search"
    if lowered in _REDIRECT_NAMES:
        return "redirect"
    if lowered in _FILE_NAMES:
        return "file"
    if lowered in _ID_NAMES or lowered.endswith("_id") or (
        samples and all(s.isdigit() for s in samples)
    ):
        return "object_id"
    return "unknown"


def build_task_surface(
    host: str,
    method: str,
    path: str,
    params: Sequence[str],
    source_file: str,
    source: str,
    line: int = 1,
    header_params: Sequence[str] = (),
    cookie_params: Sequence[str] = (),
    param_locations: Optional[Dict[str, str]] = None,
) -> Dict[str, object]:
    """Build a task surface with stable route/parameter IDs and samples."""
    method = (method or "GET").upper()
    parsed = urlsplit(path or "/")
    query_pairs = parse_qsl(parsed.query, keep_blank_values=True)

    route_keys: List[Tuple[str, str]] = [
        (k, v) for k, v in query_pairs if k.lower() in ROUTE_KEY_NAMES
    ]
    path_template = normalize_path_template(parsed.path or "/")
    route_id = _sha_id(
        "route",
        (host or "").lower(),
        method,
        path_template,
        "&".join(f"{k}={v}" for k, v in sorted(route_keys)),
    )

    materialized_path, samples = materialize_path(path or "/")
    path_placeholders = set(re.findall(r"\{([^{}]+)\}", parsed.path or ""))
    path_placeholders |= set(re.findall(r"\{([^{}]+)\}", path_template))
    for name in path_placeholders:
        samples.setdefault(name, [_sample_for(name, "path")])
    query_keys = [k for k, _ in query_pairs]

    header_names = [h for h in header_params if h]
    cookie_names = [c for c in cookie_params if c]
    # Parameter names: executable params first, then path/query/header keys.
    names: List[str] = []
    for name in [*params, *path_placeholders, *query_keys, *header_names, *cookie_names]:
        if name and name not in names:
            names.append(name)

    executable_names: List[str] = []
    parameters: List[Dict[str, object]] = []
    parameter_ids: List[str] = []
    occurrences: Dict[Tuple[str, str], int] = {}
    for name in names:
        if name in header_names:
            location = "header"
        elif name in cookie_names:
            location = "cookie"
        elif param_locations and name in param_locations:
            location = param_locations[name]
        elif name in path_placeholders:
            location = "path"
        elif method in {"POST", "PUT", "PATCH"} and name not in query_keys:
            location = "body"
        else:
            location = "query"
        key = (location, name)
        occurrence = occurrences.get(key, 0)
        occurrences[key] = occurrence + 1
        parameter_id = _sha_id("param", route_id, location, name, str(occurrence))
        sample_values = list(dict.fromkeys(samples.get(name, [])))
        if not sample_values:
            sample_values = [_sample_for(name, "path" if location == "path" else "query")]
        parameters.append(
            {
                "parameter_id": parameter_id,
                "name": name,
                "location": location,
                "occurrence": occurrence,
                "sample_values": sample_values,
                "semantic_class": _semantic_class(name, location, sample_values),
                "source": source,
                "confidence": 1.0 if source != "wordlist" else 0.3,
            }
        )
        parameter_ids.append(parameter_id)
        if location not in {"header", "cookie"}:
            executable_names.append(name)

    for name in [*header_names, *cookie_names]:
        samples.setdefault(name, ["test"])

    return {
        "method": method,
        "path": materialized_path,
        "path_template": path_template,
        "route_id": route_id,
        "route_key_params": {k: v for k, v in route_keys},
        "parameters": parameters,
        "parameter_ids": parameter_ids,
        "sample_values": {
            name: list(dict.fromkeys(values)) for name, values in samples.items()
        },
        "extracted_params": executable_names,
        "header_params": header_names,
        "cookie_params": cookie_names,
        "source_file": source_file,
        "line": int(line or 1),
        "source": source,
    }


def rekey_surface(surface: Dict[str, object], route_id: str) -> None:
    """Recompute parameter IDs after a legacy surface is attached to a host route."""
    surface["route_id"] = route_id
    ids: List[str] = []
    for param in surface.get("parameters") or []:
        pid = _sha_id(
            "param",
            route_id,
            str(param.get("location", "")),
            str(param.get("name", "")),
            str(param.get("occurrence", 0)),
        )
        param["parameter_id"] = pid
        ids.append(pid)
    surface["parameter_ids"] = ids


def add_parameters(
    surface: Dict[str, object],
    names: Sequence[str],
    *,
    location: str = "query",
    source: str = "wordlist",
    confidence: float = 0.3,
) -> List[str]:
    """Add mined parameters to a surface without changing its route identity."""
    route_id = str(surface["route_id"])
    existing = {str(p.get("name")) for p in (surface.get("parameters") or [])}
    added: List[str] = []
    for name in names:
        if not name or name in existing:
            continue
        if name.lower() in ROUTE_KEY_NAMES:
            continue
        parameter_id = _sha_id("param", route_id, location, name, "0")
        sample_values = ["test"]
        surface.setdefault("parameters", []).append(
            {
                "parameter_id": parameter_id,
                "name": name,
                "location": location,
                "occurrence": 0,
                "sample_values": sample_values,
                "semantic_class": _semantic_class(name, location, sample_values),
                "source": source,
                "confidence": confidence,
            }
        )
        surface.setdefault("parameter_ids", []).append(parameter_id)
        surface.setdefault("extracted_params", []).append(name)
        surface.setdefault("sample_values", {})[name] = sample_values
        existing.add(name)
        added.append(name)
    return added


def merge_surfaces(target: Dict[str, object], incoming: Dict[str, object]) -> None:
    """Merge same-route surfaces: union params, parameter IDs and samples."""
    assert target["route_id"] == incoming["route_id"]
    names = list(target.get("extracted_params") or [])
    for name in incoming.get("extracted_params") or []:
        if name not in names:
            names.append(name)
    target["extracted_params"] = names

    existing_ids = set(target.get("parameter_ids") or [])
    target_params = {
        str(p.get("parameter_id")): p for p in (target.get("parameters") or [])
    }
    for param in incoming.get("parameters") or []:
        pid = param["parameter_id"]
        if pid not in existing_ids:
            target.setdefault("parameters", []).append(param)
            target.setdefault("parameter_ids", []).append(pid)
            existing_ids.add(pid)
            target_params[pid] = param
        else:
            existing = target_params.get(pid)
            if existing is not None:
                bucket = list(existing.get("sample_values") or [])
                for value in param.get("sample_values") or []:
                    if value not in bucket:
                        bucket.append(value)
                existing["sample_values"] = bucket[:5]

    headers = list(target.get("header_params") or [])
    for name in incoming.get("header_params") or []:
        if name not in headers:
            headers.append(name)
    target["header_params"] = headers

    cookies = list(target.get("cookie_params") or [])
    for name in incoming.get("cookie_params") or []:
        if name not in cookies:
            cookies.append(name)
    target["cookie_params"] = cookies

    merged_samples = dict(target.get("sample_values") or {})
    for name, values in (incoming.get("sample_values") or {}).items():
        bucket = list(merged_samples.get(name, []))
        for value in values:
            if value not in bucket:
                bucket.append(value)
        merged_samples[name] = bucket[:5]
    target["sample_values"] = merged_samples
